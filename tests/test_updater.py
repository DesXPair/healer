"""Tests for systemd self-updater, installer hardening, and public documentation sanitization."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent


def _find_usable_bash() -> str | None:
    if platform.system() == "Windows":
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        if git_bash.exists():
            return str(git_bash)
        return None
    return shutil.which("bash")


def _to_bash_path(path: Path) -> str:
    s = str(path.resolve())
    if platform.system() == "Windows" and len(s) >= 2 and s[1] == ":":
        drive = s[0].lower()
        rest = s[2:].replace("\\", "/")
        return f"/{drive}{rest}"
    return s


def test_updater_files_and_lf_endings():
    required = [
        ROOT_DIR / "deploy" / "sentinel-updater.sh",
        ROOT_DIR / "deploy" / "sentinel-healer-updater.service",
        ROOT_DIR / "deploy" / "sentinel-healer-updater.timer",
        ROOT_DIR / "install.sh",
        ROOT_DIR / "uninstall.sh",
    ]
    for fpath in required:
        assert fpath.exists(), f"Missing {fpath}"
        raw = fpath.read_bytes()
        assert b"\r\n" not in raw, f"CRLF detected in {fpath.name}"

    service_text = (ROOT_DIR / "deploy" / "sentinel-healer-updater.service").read_text(encoding="utf-8")
    timer_text = (ROOT_DIR / "deploy" / "sentinel-healer-updater.timer").read_text(encoding="utf-8")
    install_text = (ROOT_DIR / "install.sh").read_text(encoding="utf-8")
    uninstall_text = (ROOT_DIR / "uninstall.sh").read_text(encoding="utf-8")

    assert "ExecStart=/usr/local/bin/sentinel-updater" in service_text
    assert "WantedBy=timers.target" in timer_text
    assert "sentinel-healer-updater.timer" in install_text
    assert "--unattended" in install_text
    assert "sentinel-healer-updater.timer" in uninstall_text


def test_readme_minimal_and_no_extra_markdown_docs():
    readme = (ROOT_DIR / "README.md").read_text(encoding="utf-8").strip()
    assert "keep our deployed apps in check for errors" in readme.lower()
    assert "cloudflare" not in readme.lower()
    assert "tunnel" not in readme.lower()
    assert len(readme.splitlines()) <= 5

    tracked_root_md = [p.name for p in ROOT_DIR.glob("*.md") if p.name not in ("token.md", ".token.md")]
    assert tracked_root_md == ["README.md"]
    assert not (ROOT_DIR / "docs").exists()


def test_updater_fetches_pulls_and_runs_install(tmp_path: Path):
    bash_bin = _find_usable_bash()
    if not bash_bin:
        pytest.skip("Portable bash binary unavailable")

    origin_bare = tmp_path / "origin.git"
    work_repo = tmp_path / "work"
    mirror_repo = tmp_path / "mirror"
    marker_file = tmp_path / "install_runs.log"
    env_file = tmp_path / "updater.env"
    lock_file = tmp_path / "updater.lock"

    git_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }

    subprocess.run(["git", "init", "--bare", str(origin_bare)], check=True, env=git_env)
    subprocess.run(["git", "clone", str(origin_bare), str(work_repo)], check=True, env=git_env)
    subprocess.run(["git", "-C", str(work_repo), "checkout", "-b", "master"], check=True, env=git_env)

    install_sh_content = (
        "#!/usr/bin/env bash\n"
        f"echo \"INSTALL $@ $(cat version.txt)\" >> \"{_to_bash_path(marker_file)}\"\n"
    )
    (work_repo / "version.txt").write_text("v1\n", encoding="utf-8")
    (work_repo / "install.sh").write_bytes(install_sh_content.encode("utf-8"))
    subprocess.run(["git", "-C", str(work_repo), "add", "."], check=True, env=git_env)
    subprocess.run(["git", "-C", str(work_repo), "commit", "-m", "v1"], check=True, env=git_env)
    subprocess.run(["git", "-C", str(work_repo), "push", "-u", "origin", "master"], check=True, env=git_env)

    subprocess.run(["git", "clone", "--branch", "master", str(origin_bare), str(mirror_repo)], check=True, env=git_env)

    env_file.write_text(
        "\n".join([
            "SENTINEL_AUTO_UPDATE=true",
            f"SENTINEL_REPO_DIR={_to_bash_path(mirror_repo)}",
            "SENTINEL_UPDATE_REMOTE=origin",
            "SENTINEL_UPDATE_BRANCH=master",
            "SENTINEL_UPDATE_ALLOW_RESET=true",
        ]) + "\n",
        encoding="utf-8",
    )

    updater_bash_path = _to_bash_path(ROOT_DIR / "deploy" / "sentinel-updater.sh")
    run_env = {
        **git_env,
        "SENTINEL_UPDATER_ENV": _to_bash_path(env_file),
        "SENTINEL_UPDATER_LOCK": _to_bash_path(lock_file),
    }

    # 1. Up to date: must NOT run install.sh
    r1 = subprocess.run([bash_bin, updater_bash_path], env=run_env, capture_output=True, text=True)
    assert r1.returncode == 0, r1.stdout + r1.stderr
    assert "Up to date" in r1.stdout
    assert not marker_file.exists()

    # 2. Push new commit v2: must pull and execute install.sh --unattended
    (work_repo / "version.txt").write_text("v2\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(work_repo), "add", "version.txt"], check=True, env=git_env)
    subprocess.run(["git", "-C", str(work_repo), "commit", "-m", "v2"], check=True, env=git_env)
    subprocess.run(["git", "-C", str(work_repo), "push", "origin", "master"], check=True, env=git_env)

    r2 = subprocess.run([bash_bin, updater_bash_path], env=run_env, capture_output=True, text=True)
    assert r2.returncode == 0, r2.stdout + r2.stderr
    assert (mirror_repo / "version.txt").read_text(encoding="utf-8").strip() == "v2"
    assert marker_file.read_text(encoding="utf-8").strip() == "INSTALL --unattended v2"

    # 3. Diverged/force-pushed remote commit: must reset cleanly and reinstall
    (work_repo / "version.txt").write_text("v3-squashed\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(work_repo), "add", "version.txt"], check=True, env=git_env)
    subprocess.run(["git", "-C", str(work_repo), "commit", "--amend", "-m", "v3"], check=True, env=git_env)
    subprocess.run(["git", "-C", str(work_repo), "push", "--force", "origin", "master"], check=True, env=git_env)

    r3 = subprocess.run([bash_bin, updater_bash_path], env=run_env, capture_output=True, text=True)
    assert r3.returncode == 0, r3.stdout + r3.stderr
    assert (mirror_repo / "version.txt").read_text(encoding="utf-8").strip() == "v3-squashed"
    lines = marker_file.read_text(encoding="utf-8").strip().splitlines()
    assert lines[-1] == "INSTALL --unattended v3-squashed"

    # 4. Path/branch injection rejected cleanly
    bad_env = {**run_env, "SENTINEL_UPDATE_BRANCH": "../bad;branch"}
    env_file.write_text(
        "\n".join([
            f"SENTINEL_REPO_DIR={_to_bash_path(mirror_repo)}",
            "SENTINEL_UPDATE_BRANCH=../bad;branch",
        ]) + "\n",
        encoding="utf-8",
    )
    r4 = subprocess.run([bash_bin, updater_bash_path], env=bad_env, capture_output=True, text=True)
    assert r4.returncode != 0

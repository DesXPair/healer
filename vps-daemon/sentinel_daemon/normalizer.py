"""Git remote normalizer and stack trace path stripper.

Converts arbitrary Git remote URLs to a canonical form (e.g., github.com/owner/repo)
and strips host/container absolute directories down to repo-relative paths.
"""

from __future__ import annotations

import hashlib
import re
from typing import Tuple


def normalize_git_remote(url: str) -> str:
    """Normalizes any Git remote URL into canonical 'host/owner/repo' format.

    Examples:
        - git@github.com:owner/repo.git -> github.com/owner/repo
        - https://github.com/owner/repo.git -> github.com/owner/repo
        - https://user:token@gitlab.com/group/subgroup/project -> gitlab.com/group/subgroup/project
        - ssh://git@bitbucket.org:7999/team/repo.git -> bitbucket.org/team/repo
    """
    if not url or not isinstance(url, str):
        return ""

    cleaned = url.strip()

    # Remove protocol prefix
    cleaned = re.sub(r"^(https?|ssh|git|rsync)://", "", cleaned)

    # Remove authentication credentials if present (user:pass@ or user@)
    cleaned = re.sub(r"^[^/@]+@", "", cleaned)

    # Handle SCP-style colon syntax: host.com:org/repo -> host.com/org/repo
    # Avoid replacing port numbers if followed by slash
    cleaned = re.sub(r"^([a-zA-Z0-9.\-]+):(?!\d+/)", r"\1/", cleaned)

    # Remove port numbers like :7999/
    cleaned = re.sub(r":\d+/", "/", cleaned)

    # Remove trailing .git or .git/
    cleaned = re.sub(r"\.git/?$", "", cleaned)

    # Remove trailing slashes
    cleaned = cleaned.rstrip("/")

    # Lowercase canonical host and path
    return cleaned.lower()


# Common container root directory prefixes to strip
CONTAINER_PREFIX_REGEX = re.compile(
    r"(?:/app/|/usr/src/app/|/var/www/html/|/var/www/|/workspace/|/opt/app/|/home/[^/]+/[^/]+/|[a-zA-Z]:\\[^:\n\r]+?\\)",
    re.IGNORECASE,
)

# Line extraction regexes for Python, Node.js, .NET, Go
STACK_FRAME_REGEXES = [
    # Node.js: at Module.method (/app/src/index.ts:45:12) or at /app/src/index.ts:45:12
    re.compile(r"at (?:[^\(\n\r]+ \()?([a-zA-Z0-9_\-\./\\]+):(\d+)(?::\d+)?\)?"),
    # Python: File "/app/src/main.py", line 45, in func
    re.compile(r'File "([^"]+)", line (\d+)'),
    # C# .NET: in /app/src/Controllers/HomeController.cs:line 45
    re.compile(r"in ([a-zA-Z0-9_\-\./\\]+):line (\d+)"),
    # Generic: /path/to/file.ext:45
    re.compile(r"([a-zA-Z0-9_\-\./\\]+\.[a-zA-Z0-9]+):(\d+)"),
]

# Patterns representing runtime/framework internals that should be deprioritized
IGNORE_PATH_PATTERNS = [
    "node_modules",
    "site-packages",
    "/usr/lib",
    "/usr/local/lib",
    "System.",
    "Microsoft.",
    "python3.",
    "<anonymous>",
]


def strip_stack_trace_paths(
    stack_trace: str, repo_name: str | None = None
) -> Tuple[str, str | None, int | None]:
    """Cleans container and host prefixes from a stack trace and locates top app frame.

    Returns:
        (cleaned_stack_trace, primary_repo_relative_path, primary_line_number)
    """
    if not stack_trace:
        return "", None, None

    cleaned_lines = []
    primary_path: str | None = None
    primary_line: int | None = None

    for line in stack_trace.splitlines():
        # Replace common container roots
        normalized_line = CONTAINER_PREFIX_REGEX.sub("", line)
        cleaned_lines.append(normalized_line)

        # Attempt to detect primary application file and line if not yet found
        if primary_path is None:
            for pattern in STACK_FRAME_REGEXES:
                match = pattern.search(line)
                if match:
                    raw_path = match.group(1)
                    raw_line_str = match.group(2)

                    # Skip framework / library internal files
                    if any(ignored in raw_path for ignored in IGNORE_PATH_PATTERNS):
                        continue

                    # Strip container prefixes and leading slashes
                    rel_path = CONTAINER_PREFIX_REGEX.sub("", raw_path).lstrip("/\\")

                    # If repo name is provided, strip repo root name if repeated
                    if repo_name and rel_path.lower().startswith(f"{repo_name.lower()}/"):
                        rel_path = rel_path[len(repo_name) + 1 :]

                    try:
                        primary_path = rel_path
                        primary_line = int(raw_line_str)
                    except ValueError:
                        pass
                    break

    cleaned_trace = "\n".join(cleaned_lines)
    return cleaned_trace, primary_path, primary_line


def compute_error_fingerprint(
    exception_type: str,
    repo_relative_path: str | None,
    line_number: int | None,
    message: str,
) -> str:
    """Computes a deterministic SHA-256 fingerprint for deduplicating recurring errors."""
    norm_type = (exception_type or "UnknownError").strip()
    norm_path = (repo_relative_path or "unknown").strip().lower()
    norm_line = str(line_number or 0)

    # Normalize message by removing memory addresses, timestamps, and UUIDs
    clean_msg = re.sub(r"0x[0-9a-fA-F]+", "0x...", message or "")
    clean_msg = re.sub(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", "UUID", clean_msg)
    clean_msg = re.sub(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}", "TIMESTAMP", clean_msg)
    clean_msg = clean_msg.strip()

    fingerprint_raw = f"{norm_type}:{norm_path}:{norm_line}:{clean_msg}"
    return hashlib.sha256(fingerprint_raw.encode("utf-8")).hexdigest()

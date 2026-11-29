#!/usr/bin/env bash
set -euo pipefail

ENV_FILE="${SENTINEL_UPDATER_ENV:-/etc/sentinel-healer-updater.env}"
LOCK_FILE="${SENTINEL_UPDATER_LOCK:-/run/sentinel-healer-updater.lock}"

AUTO_UPDATE="true"
REPO_DIR="${SENTINEL_REPO_DIR:-/opt/sentinel-healer-src}"
REMOTE_NAME="${SENTINEL_UPDATE_REMOTE:-origin}"
BRANCH_NAME="${SENTINEL_UPDATE_BRANCH:-master}"
ALLOW_RESET="${SENTINEL_UPDATE_ALLOW_RESET:-true}"
SKIP_INSTALL="${SENTINEL_UPDATER_SKIP_INSTALL:-false}"

log() {
    printf '%s [sentinel-updater] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*"
}

strip_quotes() {
    local val="$1"
    val="${val#\"}"
    val="${val%\"}"
    val="${val#\'}"
    val="${val%\'}"
    printf '%s' "$val"
}

if [[ -f "${ENV_FILE}" ]]; then
    while IFS= read -r raw_line || [[ -n "${raw_line}" ]]; do
        line="${raw_line%$'\r'}"
        [[ -z "${line}" || "${line}" =~ ^[[:space:]]*# ]] && continue
        if [[ "${line}" =~ ^([A-Z0-9_]+)=(.*)$ ]]; then
            k="${BASH_REMATCH[1]}"
            v="$(strip_quotes "${BASH_REMATCH[2]}")"
            case "${k}" in
                SENTINEL_AUTO_UPDATE) AUTO_UPDATE="${v}" ;;
                SENTINEL_REPO_DIR) REPO_DIR="${v}" ;;
                SENTINEL_UPDATE_REMOTE) REMOTE_NAME="${v}" ;;
                SENTINEL_UPDATE_BRANCH) BRANCH_NAME="${v}" ;;
                SENTINEL_UPDATE_ALLOW_RESET) ALLOW_RESET="${v}" ;;
            esac
        fi
    done < "${ENV_FILE}"
fi

if [[ "${AUTO_UPDATE}" != "true" && "${AUTO_UPDATE}" != "1" ]]; then
    log "Auto-update disabled by configuration."
    exit 0
fi

if [[ ! "${REMOTE_NAME}" =~ ^[A-Za-z0-9._-]+$ ]]; then
    log "ERROR: Invalid remote name '${REMOTE_NAME}'."
    exit 1
fi

if [[ ! "${BRANCH_NAME}" =~ ^[A-Za-z0-9._/-]+$ ]] || [[ "${BRANCH_NAME}" == *".."* ]]; then
    log "ERROR: Invalid branch name '${BRANCH_NAME}'."
    exit 1
fi

if [[ -z "${REPO_DIR}" || ! -d "${REPO_DIR}" ]]; then
    log "ERROR: Repository directory does not exist: '${REPO_DIR}'."
    exit 1
fi

REPO_DIR="$(cd "${REPO_DIR}" && pwd -P)"
if [[ ! -d "${REPO_DIR}/.git" ]]; then
    log "ERROR: Directory is not a git repository: '${REPO_DIR}'."
    exit 1
fi

INSTALL_SCRIPT="${REPO_DIR}/install.sh"
if [[ ! -f "${INSTALL_SCRIPT}" ]]; then
    log "ERROR: Missing installer at '${INSTALL_SCRIPT}'."
    exit 1
fi

LOCK_DIR="$(dirname "${LOCK_FILE}")"
mkdir -p "${LOCK_DIR}"

exec 9>"${LOCK_FILE}"
if command -v flock >/dev/null 2>&1; then
    if ! flock -n 9; then
        log "Another update run is already active; skipping."
        exit 0
    fi
fi

export GIT_TERMINAL_PROMPT=0

if ! git -c safe.directory="${REPO_DIR}" -C "${REPO_DIR}" fetch --prune --quiet "${REMOTE_NAME}" "${BRANCH_NAME}"; then
    log "ERROR: git fetch failed for ${REMOTE_NAME}/${BRANCH_NAME}."
    exit 1
fi

LOCAL_SHA="$(git -c safe.directory="${REPO_DIR}" -C "${REPO_DIR}" rev-parse HEAD)"
REMOTE_REF="refs/remotes/${REMOTE_NAME}/${BRANCH_NAME}"
if ! REMOTE_SHA="$(git -c safe.directory="${REPO_DIR}" -C "${REPO_DIR}" rev-parse --verify "${REMOTE_REF}")"; then
    log "ERROR: Unable to resolve ${REMOTE_REF}."
    exit 1
fi

if [[ "${LOCAL_SHA}" == "${REMOTE_SHA}" ]]; then
    log "Up to date (${LOCAL_SHA:0:12})."
    exit 0
fi

log "Update detected (${LOCAL_SHA:0:12} -> ${REMOTE_SHA:0:12}); applying git update."

UPDATED="false"
if git -c safe.directory="${REPO_DIR}" -C "${REPO_DIR}" diff --quiet && \
   git -c safe.directory="${REPO_DIR}" -C "${REPO_DIR}" diff --cached --quiet; then
    if git -c safe.directory="${REPO_DIR}" -C "${REPO_DIR}" merge --ff-only "${REMOTE_SHA}" >/dev/null 2>&1; then
        UPDATED="true"
    fi
fi

if [[ "${UPDATED}" != "true" ]]; then
    if [[ "${ALLOW_RESET}" == "true" || "${ALLOW_RESET}" == "1" ]]; then
        git -c safe.directory="${REPO_DIR}" -C "${REPO_DIR}" checkout -f -B "${BRANCH_NAME}" "${REMOTE_SHA}" >/dev/null 2>&1 || \
        git -c safe.directory="${REPO_DIR}" -C "${REPO_DIR}" reset --hard "${REMOTE_SHA}" >/dev/null
        UPDATED="true"
    else
        log "ERROR: Cannot fast-forward with local changes or diverged history while SENTINEL_UPDATE_ALLOW_RESET=${ALLOW_RESET}."
        exit 1
    fi
fi

NEW_SHA="$(git -c safe.directory="${REPO_DIR}" -C "${REPO_DIR}" rev-parse HEAD)"
if [[ "${NEW_SHA}" != "${REMOTE_SHA}" ]]; then
    log "ERROR: Expected HEAD ${REMOTE_SHA} after update, got ${NEW_SHA}."
    exit 1
fi

if [[ "${SKIP_INSTALL}" == "true" ]]; then
    log "Updated repository cleanly to ${NEW_SHA:0:12} (install skipped)."
    exit 0
fi

log "Running installer at ${INSTALL_SCRIPT}..."
cd "${REPO_DIR}"
SENTINEL_RUNNING_UPDATER=1 bash "${INSTALL_SCRIPT}" --unattended
log "Self-update completed successfully (${NEW_SHA:0:12})."

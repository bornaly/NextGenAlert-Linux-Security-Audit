#!/usr/bin/env bash

set -Eeuo pipefail

PRODUCT_NAME="NextGenAlert Linux Security Audit"
INSTALL_ROOT="/opt/nextgenalert"
VENV_PATH="${INSTALL_ROOT}/venv"
CLI_LINK="/usr/local/bin/nextgenalert"
SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

log() {
    printf '[NextGenAlert] %s\n' "$*"
}

fail() {
    printf '[NextGenAlert] ERROR: %s\n' "$*" >&2
    exit 1
}

if [[ "${EUID}" -ne 0 ]]; then
    fail "Run this installer with sudo: sudo ./install.sh"
fi

[[ -f "${SOURCE_DIR}/pyproject.toml" ]] || \
    fail "pyproject.toml was not found in ${SOURCE_DIR}"

[[ -d "${SOURCE_DIR}/nextgenalert" ]] || \
    fail "The nextgenalert package directory was not found."

command -v python3 >/dev/null 2>&1 || \
    fail "Python 3 is required but was not found."

PYTHON_VERSION="$(
    python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")'
)"

python3 - <<'PY'
import sys

if sys.version_info < (3, 9):
    raise SystemExit(
        "NextGenAlert requires Python 3.9 or newer."
    )
PY

log "Installing ${PRODUCT_NAME}"
log "Source directory: ${SOURCE_DIR}"
log "Python version: ${PYTHON_VERSION}"

check_venv_support() {
    local test_dir

    test_dir="$(mktemp -d)"

    if python3 -m venv "${test_dir}/venv" >/dev/null 2>&1; then
        rm -rf "${test_dir}"
        return 0
    fi

    rm -rf "${test_dir}"
    return 1
}

if ! check_venv_support; then
    log "Installing Python venv and ensurepip support..."

    if command -v apt-get >/dev/null 2>&1; then
        PYTHON_MAJOR_MINOR="$(
            python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")'
        )"

        apt-get update

        if ! DEBIAN_FRONTEND=noninteractive \
            apt-get install -y "python${PYTHON_MAJOR_MINOR}-venv"; then
            DEBIAN_FRONTEND=noninteractive \
                apt-get install -y python3-venv
        fi
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y python3 python3-pip
    elif command -v yum >/dev/null 2>&1; then
        yum install -y python3 python3-pip
    else
        fail "Unable to install Python venv support automatically."
    fi

    check_venv_support || \
        fail "Python venv support is still unavailable after installation."
fi

if ! python3 -c 'import reportlab' >/dev/null 2>&1; then
    log "ReportLab was not detected. Installing PDF dependency..."

    if command -v apt-get >/dev/null 2>&1; then
        apt-get update
        DEBIAN_FRONTEND=noninteractive \
            apt-get install -y python3-reportlab
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y python3-reportlab || true
    elif command -v yum >/dev/null 2>&1; then
        yum install -y python3-reportlab || true
    fi
fi

if [[ -d "${INSTALL_ROOT}" ]]; then
    TIMESTAMP="$(date +%Y%m%d-%H%M%S)"
    BACKUP_PATH="${INSTALL_ROOT}.backup-${TIMESTAMP}"

    log "Backing up existing installation to ${BACKUP_PATH}"
    mv "${INSTALL_ROOT}" "${BACKUP_PATH}"
fi

log "Creating installation directory..."
install -d -m 0755 "${INSTALL_ROOT}"

log "Creating isolated Python environment..."
python3 -m venv \
    --system-site-packages \
    "${VENV_PATH}"

log "Updating packaging tools..."
"${VENV_PATH}/bin/python" -m pip install \
    --disable-pip-version-check \
    --upgrade \
    pip setuptools wheel

log "Installing NextGenAlert..."
"${VENV_PATH}/bin/python" -m pip install \
    --disable-pip-version-check \
    "${SOURCE_DIR}"

[[ -x "${VENV_PATH}/bin/nextgenalert" ]] || \
    fail "The NextGenAlert command was not created."

ln -sfn \
    "${VENV_PATH}/bin/nextgenalert" \
    "${CLI_LINK}"

chmod 0755 "${CLI_LINK}"

log "Verifying installation..."

"${CLI_LINK}" version >/dev/null || \
    fail "Version verification failed."

"${CLI_LINK}" doctor || \
    log "Doctor reported compatibility warnings. Installation remains available."

log "Installation completed successfully."
echo
echo "Command installed:"
echo "  ${CLI_LINK}"
echo
echo "Next steps:"
echo "  nextgenalert version"
echo "  nextgenalert doctor"
echo "  sudo nextgenalert scan"

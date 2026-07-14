#!/usr/bin/env bash

set -Eeuo pipefail

PRODUCT_NAME="NextGenAlert Linux Security Audit"
INSTALL_ROOT="/opt/nextgenalert"
CLI_LINK="/usr/local/bin/nextgenalert"

log() {
    printf '[NextGenAlert] %s\n' "$*"
}

fail() {
    printf '[NextGenAlert] ERROR: %s\n' "$*" >&2
    exit 1
}

if [[ "${EUID}" -ne 0 ]]; then
    fail "Run this uninstaller with sudo: sudo ./uninstall.sh"
fi

log "Uninstalling ${PRODUCT_NAME}"

if [[ -L "${CLI_LINK}" || -e "${CLI_LINK}" ]]; then
    rm -f "${CLI_LINK}"
    log "Removed command: ${CLI_LINK}"
else
    log "Command not found: ${CLI_LINK}"
fi

if [[ -d "${INSTALL_ROOT}" ]]; then
    rm -rf "${INSTALL_ROOT}"
    log "Removed installation: ${INSTALL_ROOT}"
else
    log "Installation directory not found: ${INSTALL_ROOT}"
fi

echo
log "Uninstallation completed successfully."
echo
echo "Reports were not deleted."
echo "Existing reports remain in the configured report directory."

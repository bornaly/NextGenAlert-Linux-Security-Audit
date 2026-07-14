#!/usr/bin/env bash

set -Eeuo pipefail

VERSION="1.0.0-beta.1"
PROJECT_NAME="NextGenAlert-Linux-Security-Audit"
SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RELEASE_ROOT="${SOURCE_DIR}/release"
STAGING_DIR="${RELEASE_ROOT}/${PROJECT_NAME}-${VERSION}"
ZIP_PATH="${RELEASE_ROOT}/${PROJECT_NAME}-${VERSION}.zip"

log() {
    printf '[NextGenAlert Release] %s\n' "$*"
}

fail() {
    printf '[NextGenAlert Release] ERROR: %s\n' "$*" >&2
    exit 1
}

command -v rsync >/dev/null 2>&1 || \
    fail "rsync is required."

command -v zip >/dev/null 2>&1 || \
    fail "zip is required."

[[ -f "${SOURCE_DIR}/pyproject.toml" ]] || \
    fail "pyproject.toml was not found."

[[ -f "${SOURCE_DIR}/install.sh" ]] || \
    fail "install.sh was not found."

[[ -f "${SOURCE_DIR}/uninstall.sh" ]] || \
    fail "uninstall.sh was not found."

log "Building release ${VERSION}"

rm -rf "${STAGING_DIR}"
rm -f "${ZIP_PATH}"

mkdir -p "${STAGING_DIR}"

rsync -a \
    --exclude='.git/' \
    --exclude='.github/' \
    --exclude='.idea/' \
    --exclude='.vscode/' \
    --exclude='.venv/' \
    --exclude='venv/' \
    --exclude='release/' \
    --exclude='build/' \
    --exclude='dist/' \
    --exclude='*.egg-info/' \
    --exclude='__pycache__/' \
    --exclude='*.pyc' \
    --exclude='*.pyo' \
    --exclude='*.before-*' \
    --exclude='*.nextgenalert-backup' \
    --exclude='*.backup' \
    --exclude='*.backup-*' \
    --exclude='*backup*' \
    --exclude='LICENSE.short-summary-backup' \
    --exclude='README.md.before-release-readme' \
    --exclude='PRODUCT_REQUIREMENTS.md' \
    --exclude='CODING_STANDARDS.md' \
    --exclude='.gitignore' \
    --exclude='*.log' \
    --exclude='.pytest_cache/' \
    --exclude='.mypy_cache/' \
    --exclude='.ruff_cache/' \
    --exclude='Reports/' \
    "${SOURCE_DIR}/" \
    "${STAGING_DIR}/"

find "${STAGING_DIR}" \
    -type d \
    -name '__pycache__' \
    -prune \
    -exec rm -rf {} +

find "${STAGING_DIR}" \
    -type f \
    \( \
        -name '*.pyc' \
        -o -name '*.pyo' \
        -o -name '*.before-*' \
        -o -name '*.nextgenalert-backup' \
        -o -name '*.backup' \
        -o -name '*.backup-*' \
        -o -name '*backup*' \
    \) \
    -delete


# Remove empty development placeholder directories from the customer package.
for directory in \
    scripts \
    examples \
    docs \
    screenshots \
    tests \
    installer
do
    if [[ -d "${STAGING_DIR}/${directory}" ]] && \
       [[ -z "$(find "${STAGING_DIR}/${directory}" -mindepth 1 -print -quit)" ]]; then
        rmdir "${STAGING_DIR}/${directory}"
    fi
done

chmod 0755 \
    "${STAGING_DIR}/install.sh" \
    "${STAGING_DIR}/uninstall.sh"

log "Validating shell scripts..."

bash -n "${STAGING_DIR}/install.sh"
bash -n "${STAGING_DIR}/uninstall.sh"

log "Compiling Python source..."

python3 -m compileall \
    -q \
    "${STAGING_DIR}/nextgenalert"

find "${STAGING_DIR}" \
    -type d \
    -name '__pycache__' \
    -prune \
    -exec rm -rf {} +

log "Creating ZIP archive..."

(
    cd "${RELEASE_ROOT}"
    zip -qr \
        "$(basename "${ZIP_PATH}")" \
        "$(basename "${STAGING_DIR}")"
)

[[ -s "${ZIP_PATH}" ]] || \
    fail "Release ZIP was not created."

log "Release created successfully."
echo
echo "Release folder:"
echo "  ${STAGING_DIR}"
echo
echo "ZIP package:"
echo "  ${ZIP_PATH}"
echo
echo "SHA256:"
sha256sum "${ZIP_PATH}"

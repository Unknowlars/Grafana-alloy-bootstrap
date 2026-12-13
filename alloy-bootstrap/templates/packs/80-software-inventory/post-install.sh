#!/usr/bin/env bash
# post-install.sh — runs automatically when this pack is selected by setup.sh
# Uses the same installer as the one-line install, so both paths end up identical:
# deps (jq, curl, openssl), /opt/linux-inventory, EOL data, cron, initial run.
set -euo pipefail

PACK_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

bash "${PACK_DIR}/deploy-inventory.sh"

#!/bin/sh
set -eu
umask 077
config=${KEVINS_VAULT_CONFIG:-/root/.config/site-builder/config}
if [ -f "$config" ]; then
    # Owner-controlled shell file containing only CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID.
    . "$config"
fi
export CLOUDFLARE_API_TOKEN="${CLOUDFLARE_API_TOKEN:-}"
export CLOUDFLARE_ACCOUNT_ID="${CLOUDFLARE_ACCOUNT_ID:-}"
exec python3 "$(dirname "$0")/vault.py" "$@"

#!/bin/sh
set -eu

# Ensure the persistent SQLite named volume is writable by the non-root drishti user
# even when upgrading an existing root-owned volume from P0/P1.
if [ "$(id -u)" = "0" ]; then
    mkdir -p /var/lib/drishti
    chown -R drishti:drishti /var/lib/drishti || true
    exec gosu drishti "$@"
fi

exec "$@"

#!/bin/sh
set -eu

PUID="${PUID:-99}"
PGID="${PGID:-100}"

if ! getent group "${PGID}" >/dev/null 2>&1; then
  groupadd -g "${PGID}" formgate || true
fi
if ! getent passwd "${PUID}" >/dev/null 2>&1; then
  useradd -u "${PUID}" -g "${PGID}" -M -s /usr/sbin/nologin formgate || true
fi

mkdir -p "${CONFIG_DIR:-/config}"
chown "${PUID}:${PGID}" "${CONFIG_DIR:-/config}"
chmod 750 "${CONFIG_DIR:-/config}"

# Root legt den Tresor an und wechselt dann den Benutzer.
# SETUID bleibt beim Entrypoint, der Prozess selbst gibt die Capabilities ab.
exec setpriv --reuid="${PUID}" --regid="${PGID}" --init-groups --inh-caps=-all \
  gunicorn "app.main:app" \
    --bind "0.0.0.0:${PORT:-8795}" \
    --workers 1 \
    --threads 8 \
    --timeout 600 \
    --access-logfile - \
    --error-logfile - \
    --access-logformat '%(h)s %(m)s %(U)s %(s)s %(M)sms'

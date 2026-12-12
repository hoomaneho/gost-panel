#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $EUID -eq 0 ]] || { echo 'Run as root.' >&2; exit 1; }
mode="${1:---check}"
[[ "$mode" == --check || "$mode" == --apply ]] || { echo 'Usage: update.sh [--check|--apply]' >&2; exit 2; }
command -v git >/dev/null 2>&1 || { echo '{"error":"git is missing"}'; exit 1; }
SETTINGS=/etc/gost-wg-panel/settings.json
[[ -r "$SETTINGS" ]] || { echo '{"error":"panel is not installed"}'; exit 1; }
REPO="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("update_repo", ""))' "$SETTINGS")"
[[ -n "$REPO" ]] || { echo '{"error":"update source is not configured"}'; exit 1; }
CURRENT="$(cat /opt/gost-wg-panel/VERSION 2>/dev/null || echo 0.0.0)"
WORK="$(mktemp -d /tmp/gost-wg-update.XXXXXX)"
cleanup(){ rm -rf -- "$WORK"; }
trap cleanup EXIT
if ! git clone --quiet --depth 1 "$REPO" "$WORK/source"; then echo '{"error":"could not reach the public update repository"}'; exit 1; fi
LATEST="$(cat "$WORK/source/VERSION" 2>/dev/null || true)"
[[ "$LATEST" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?$ ]] || { echo '{"error":"update version is missing or invalid"}'; exit 1; }
if [[ "$mode" == --check ]]; then
  python3 - "$CURRENT" "$LATEST" <<'PY'
import json,sys
print(json.dumps({'current':sys.argv[1],'latest':sys.argv[2],'available':sys.argv[1]!=sys.argv[2]}))
PY
  exit 0
fi
[[ "$LATEST" != "$CURRENT" ]] || { echo '{"error":"already up to date"}'; exit 1; }
for f in app/server.py app/index.html app/login.html app/style.css app/responsive.css app/app.js app/login.js adapter/panel_api.py adapter/client.py adapter/gost_wg_limits.py adapter/name_rules.py install.sh update.sh VERSION; do
  [[ -f "$WORK/source/$f" ]] || { echo "Missing release file: $f" >&2; exit 1; }
done
mkdir -p -m 0700 /root/gost-wg-panel-backups
BACKUP_TMP=/root/gost-wg-panel-backups/latest.tar.gz.tmp
BACKUP=/root/gost-wg-panel-backups/latest.tar.gz
rm -f -- "$BACKUP_TMP"
tar -C / -czf "$BACKUP_TMP" opt/gost-wg-panel/app opt/gost-wg-panel/adapter opt/gost-wg-panel/VERSION opt/gost-wg-panel/update.sh etc/gost-wireguard etc/gost-wg-panel etc/wireguard/wg-gost.conf var/lib/gost-wireguard
chmod 0600 "$BACKUP_TMP"
mv -f -- "$BACKUP_TMP" "$BACKUP"
systemctl stop gost-wg-panel.service
install -d -o root -g root -m 0755 /opt/gost-wg-panel/app /opt/gost-wg-panel/adapter
for f in server.py index.html login.html style.css responsive.css app.js login.js; do install -m 0644 "$WORK/source/app/$f" "/opt/gost-wg-panel/app/$f"; done
for f in panel_api.py client.py gost_wg_limits.py name_rules.py; do
  install -m 0644 "$WORK/source/adapter/$f" "/opt/gost-wg-panel/adapter/$f"
done
install -m 0600 "$WORK/source/adapter/panel_api.py" /opt/gost-wg-panel/adapter/panel_api.py
install -m 0644 "$WORK/source/adapter/client.py" /etc/gost-wireguard/client.py
install -m 0644 "$WORK/source/adapter/gost_wg_limits.py" /etc/gost-wireguard/gost_wg_limits.py
install -m 0644 "$WORK/source/adapter/name_rules.py" /etc/gost-wireguard/name_rules.py
install -m 0644 "$WORK/source/VERSION" /opt/gost-wg-panel/VERSION
install -m 0750 "$WORK/source/update.sh" /opt/gost-wg-panel/update.sh
if ! systemctl restart gost-wg-limits.service; then
  tar -C / -xzf "$BACKUP"
  systemctl start gost-wg-panel.service || true
  echo '{"error":"update failed; previous files restored from the private backup"}'
  exit 1
fi
if ! systemctl start gost-wg-panel.service; then
  tar -C / -xzf "$BACKUP"
  systemctl restart gost-wg-limits.service || true
  systemctl start gost-wg-panel.service || true
  echo '{"error":"panel did not start; previous files restored from the private backup"}'
  exit 1
fi
printf '{"updated":true,"previous":"%s","current":"%s","backup":"%s"}\n' "$CURRENT" "$LATEST" "$BACKUP"

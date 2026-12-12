#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

fail(){ printf 'Install stopped: %s\n' "$*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || fail 'Run with sudo: sudo bash install.sh'
[[ -r /etc/os-release ]] || fail 'Cannot identify this Linux distribution.'
. /etc/os-release
[[ ${ID:-} == ubuntu ]] || fail 'This first release supports Ubuntu Server only.'
[[ ${VERSION_ID:-} == 22.04 || ${VERSION_ID:-} == 24.04 ]] || fail 'Use Ubuntu 22.04 or 24.04 LTS.'

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
UPDATE_REPO="$(git -C "$ROOT_DIR" remote get-url origin 2>/dev/null || true)"
for f in app/server.py app/index.html app/login.html app/style.css app/responsive.css app/app.js app/login.js adapter/panel_api.py adapter/client.py adapter/gost_wg_limits.py adapter/name_rules.py; do
  [[ -f "$ROOT_DIR/$f" ]] || fail "Package file missing: $f"
done

# Refuse to overwrite any existing WireGuard service, panel or client database.
if command -v wg >/dev/null 2>&1 && [[ -n "$(wg show interfaces 2>/dev/null || true)" ]]; then fail 'An active WireGuard interface was found. Install only on a fresh server.'; fi
[[ ! -e /etc/gost-wireguard ]] || fail '/etc/gost-wireguard already exists; refusing to overwrite.'
[[ ! -e /etc/systemd/system/gost-wg-panel.service ]] || fail 'A panel service already exists.'
[[ ! -e /etc/wireguard/wg-gost.conf ]] || fail 'A wg-gost configuration already exists.'

command -v ip >/dev/null 2>&1 || fail 'The iproute2 tools are missing.'
OUT_IF="$(ip -4 route show default | awk 'NR==1 {for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')"
[[ -n "$OUT_IF" ]] || fail 'Could not identify the default outbound interface.'
PUBLIC_IP="$(python3 - <<'PY'
import urllib.request
try:
    with urllib.request.urlopen('https://api.ipify.org',timeout=8) as r: print(r.read(64).decode('ascii').strip())
except Exception: pass
PY
)"
[[ "$PUBLIC_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || fail 'Could not detect the public IPv4 address. Check server Internet access and retry.'

read -r -p 'WireGuard UDP port [51821]: ' WG_PORT
WG_PORT=${WG_PORT:-51821}
[[ "$WG_PORT" =~ ^[0-9]+$ ]] && (( WG_PORT>=1 && WG_PORT<=65535 )) || fail 'Invalid UDP port.'
if ss -H -lun 2>/dev/null | awk '{print $5}' | grep -Eq "(^|:)${WG_PORT}$"; then fail "UDP port $WG_PORT is already in use."; fi

PANEL_PORT=9444
if ss -H -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "(^|:)${PANEL_PORT}$"; then fail "TCP port $PANEL_PORT is already in use."; fi

printf '\nDetected public IPv4: %s\nOutbound interface: %s\n' "$PUBLIC_IP" "$OUT_IF"
printf 'WireGuard endpoint for client profiles: %s:%s/UDP\n' "$PUBLIC_IP" "$WG_PORT"
printf 'The admin panel will use HTTPS on the detected public IPv4. Its self-signed certificate causes a first-visit browser warning.\n\n'
read -r -p 'Type INSTALL to continue on this fresh server: ' CONFIRM
[[ "$CONFIRM" == INSTALL ]] || fail 'Confirmation did not match; no files were installed.'

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y wireguard-tools nftables iptables curl git openssl python3 python3-aiohttp python3-qrcode python3-pil ufw
UPDATE_REPO="$(git -C "$ROOT_DIR" remote get-url origin 2>/dev/null || true)"
export UPDATE_REPO

# Re-check after package installation and before creating service state.
[[ -z "$(wg show interfaces 2>/dev/null || true)" ]] || fail 'A WireGuard interface appeared; stopping before configuration.'
install -d -o root -g root -m 0750 /etc/gost-wireguard
install -d -o root -g root -m 0700 /var/lib/gost-wireguard/clients
install -d -o root -g root -m 0750 /opt/gost-wg-panel/app /opt/gost-wg-panel/adapter
install -d -o root -g root -m 0750 /etc/gost-wg-panel
install -d -o root -g root -m 0755 /etc/wireguard
if ! getent group gost-wg-panel >/dev/null; then groupadd --system gost-wg-panel; fi

install -m 0644 "$ROOT_DIR/adapter/gost_wg_limits.py" /etc/gost-wireguard/gost_wg_limits.py
install -m 0644 "$ROOT_DIR/adapter/client.py" /etc/gost-wireguard/client.py
install -m 0644 "$ROOT_DIR/adapter/name_rules.py" /etc/gost-wireguard/name_rules.py
install -m 0600 "$ROOT_DIR/adapter/panel_api.py" /opt/gost-wg-panel/adapter/panel_api.py
for f in server.py index.html login.html style.css responsive.css app.js login.js; do install -m 0644 "$ROOT_DIR/app/$f" "/opt/gost-wg-panel/app/$f"; done
install -m 0644 "$ROOT_DIR/VERSION" /opt/gost-wg-panel/VERSION
install -m 0750 "$ROOT_DIR/update.sh" /opt/gost-wg-panel/update.sh

SERVER_KEY="$(wg genkey)"
SERVER_PUB="$(printf '%s\n' "$SERVER_KEY" | wg pubkey)"
ENDPOINT="$PUBLIC_IP:$WG_PORT"
openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 825 -keyout /etc/gost-wg-panel/panel.key -out /etc/gost-wg-panel/panel.crt -subj "/CN=$PUBLIC_IP" -addext "subjectAltName=IP:$PUBLIC_IP" >/dev/null 2>&1
chown root:gost-wg-panel /etc/gost-wg-panel/panel.key /etc/gost-wg-panel/panel.crt
chmod 0640 /etc/gost-wg-panel/panel.key
chmod 0644 /etc/gost-wg-panel/panel.crt
python3 - "$ENDPOINT" <<'PY'
import json,pathlib,sys
p=pathlib.Path('/etc/gost-wireguard/settings.json')
p.write_text(json.dumps({'endpoint':sys.argv[1]},separators=(',',':'))+'\n')
p.chmod(0o600)
PY

cat >/etc/sysctl.d/90-gost-wg-panel.conf <<'EOF'
net.ipv4.ip_forward=1
EOF
sysctl -w net.ipv4.ip_forward=1 >/dev/null

cat >/etc/wireguard/wg-gost.conf <<EOF
[Interface]
Address = 10.92.0.1/24
ListenPort = $WG_PORT
PrivateKey = $SERVER_KEY
SaveConfig = false
PostUp = iptables -C FORWARD -i wg-gost -o $OUT_IF -j ACCEPT 2>/dev/null || iptables -A FORWARD -i wg-gost -o $OUT_IF -j ACCEPT
PostUp = iptables -C FORWARD -i $OUT_IF -o wg-gost -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || iptables -A FORWARD -i $OUT_IF -o wg-gost -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
PostUp = iptables -t nat -C POSTROUTING -s 10.92.0.0/24 -o $OUT_IF -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s 10.92.0.0/24 -o $OUT_IF -j MASQUERADE
PostDown = iptables -D FORWARD -i wg-gost -o $OUT_IF -j ACCEPT 2>/dev/null || true
PostDown = iptables -D FORWARD -i $OUT_IF -o wg-gost -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
PostDown = iptables -t nat -D POSTROUTING -s 10.92.0.0/24 -o $OUT_IF -j MASQUERADE 2>/dev/null || true
EOF
chmod 0600 /etc/wireguard/wg-gost.conf

if ! getent group gost-wg-panel >/dev/null; then groupadd --system gost-wg-panel; fi
if ! id gost-wg-panel >/dev/null 2>&1; then useradd --system --gid gost-wg-panel --home-dir /var/lib/gost-wg-panel --shell /usr/sbin/nologin gost-wg-panel; fi
chown root:gost-wg-panel /etc/gost-wg-panel
chmod 0750 /etc/gost-wg-panel

python3 - <<'PY'
import hashlib,json,pathlib,secrets
salt=secrets.token_bytes(24);password=secrets.token_urlsafe(24)
import os
ip=pathlib.Path('/etc/gost-wireguard/settings.json').read_text()
endpoint=json.loads(ip)['endpoint'];host=endpoint.rsplit(':',1)[0]
settings={'username':'admin','salt':salt.hex(),'password_hash':hashlib.pbkdf2_hmac('sha256',password.encode(),salt,600000).hex(),'origin':'https://'+host+':9444','hosts':[host+':9444'],'secure_cookie':True,'bind_host':'0.0.0.0','port':9444,'tls_cert':'/etc/gost-wg-panel/panel.crt','tls_key':'/etc/gost-wg-panel/panel.key','update_repo':os.environ.get('UPDATE_REPO','')}
p=pathlib.Path('/etc/gost-wg-panel/settings.json')
p.write_text(json.dumps(settings,separators=(',',':'))+'\n');p.chmod(0o640)
__import__('shutil').chown(p,user='root',group='gost-wg-panel')
import subprocess
fingerprint=subprocess.check_output(['openssl','x509','-in','/etc/gost-wg-panel/panel.crt','-noout','-fingerprint','-sha256'],text=True).strip()
url='https://'+host+':9444/'
pathlib.Path('/root/gost-wg-panel-access.txt').write_text('GOST WireGuard Panel\nLogin URL: '+url+'\nUsername: admin\nPassword: '+password+'\nWireGuard endpoint: '+endpoint+'\nTLS certificate fingerprint: '+fingerprint+'\n')
pathlib.Path('/root/gost-wg-panel-access.txt').chmod(0o600)
PY

cat >/etc/sudoers.d/gost-wg-panel <<'EOF'
gost-wg-panel ALL=(root) NOPASSWD: /usr/bin/python3 /opt/gost-wg-panel/adapter/panel_api.py
EOF
chmod 0440 /etc/sudoers.d/gost-wg-panel
visudo -cf /etc/sudoers.d/gost-wg-panel >/dev/null

cat >/etc/systemd/system/gost-wg-limits.service <<'EOF'
[Unit]
Description=WireGuard quota and expiration enforcement
After=network-online.target wg-quick@wg-gost.service
Requires=wg-quick@wg-gost.service
[Service]
Type=simple
ExecStart=/usr/bin/python3 /etc/gost-wireguard/gost_wg_limits.py daemon
Restart=on-failure
RestartSec=3
UMask=0077
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true
ReadWritePaths=/etc/gost-wireguard /etc/wireguard /var/lib/gost-wireguard
[Install]
WantedBy=multi-user.target
EOF
cat >/etc/systemd/system/gost-wg-panel.service <<'EOF'
[Unit]
Description=GOST WireGuard management panel
After=network-online.target gost-wg-limits.service
Wants=network-online.target gost-wg-limits.service
[Service]
User=gost-wg-panel
Group=gost-wg-panel
WorkingDirectory=/opt/gost-wg-panel/app
Environment=GOST_PANEL_SETTINGS=/etc/gost-wg-panel/settings.json
Environment=GOST_PANEL_STATE=/var/lib/gost-wg-panel
ExecStart=/usr/bin/python3 /opt/gost-wg-panel/app/server.py
StateDirectory=gost-wg-panel
StateDirectoryMode=0700
UMask=0077
PrivateTmp=true
ProtectSystem=full
ProtectHome=true
ReadWritePaths=/var/lib/gost-wg-panel
Restart=on-failure
RestartSec=3
MemoryMax=160M
[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now wg-quick@wg-gost.service gost-wg-limits.service gost-wg-panel.service
if ufw status 2>/dev/null | grep -q '^Status: active'; then
  ufw allow "$WG_PORT/udp" comment 'GOST WireGuard'
  ufw allow "$PANEL_PORT/tcp" comment 'GOST WireGuard Panel HTTPS'
  ufw route allow in on wg-gost out on "$OUT_IF" from 10.92.0.0/24 comment 'GOST WireGuard clients'
fi

printf '\nInstall complete.\n'
printf 'Panel login details are saved in: /root/gost-wg-panel-access.txt (root-only)\n'
printf 'Detected public IP: %s\n' "$PUBLIC_IP"
printf 'Panel login URL: https://%s:%s/\n' "$PUBLIC_IP" "$PANEL_PORT"
printf 'Initial browser certificate warning: compare with the fingerprint in /root/gost-wg-panel-access.txt\n'
printf 'WireGuard endpoint in new client configs: %s\n' "$ENDPOINT"
printf 'Allow UDP %s in your provider firewall/security group if one is enabled.\n' "$WG_PORT"
printf 'Allow TCP %s in your provider firewall/security group for panel login.\n' "$PANEL_PORT"

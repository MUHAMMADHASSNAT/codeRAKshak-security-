#!/usr/bin/env bash
# Set up the CodeRakshak API on a fresh Ubuntu 24.04 VM (Oracle Cloud Always Free, Ampere arm64,
# or any amd64 machine). Scans run in the full `docker` sandbox mode.
#
#   curl -fsSLO https://raw.githubusercontent.com/MUHAMMADHASSNAT/codeRAKshak-security-/main/deploy/oracle-vm/setup.sh
#   sudo bash setup.sh <commit-sha> [domain]
#
# domain defaults to <public-ip>.sslip.io, a free DNS name that points to the IP, so Caddy can get
# a Let's Encrypt HTTPS certificate. Safe to run again (e.g. to deploy a newer commit).
set -euo pipefail

COMMIT="${1:?usage: sudo bash setup.sh <commit-sha> [domain]}"
REPO="https://github.com/MUHAMMADHASSNAT/codeRAKshak-security-.git"
APP=/opt/coderakshak
STATE=/var/lib/coderakshak
SVC_USER=coderakshak

[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }

echo "== packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q docker.io python3-venv python3-pip git curl caddy iptables-persistent

PUBLIC_IP="$(curl -fsS https://api.ipify.org || true)"
DOMAIN="${2:-${PUBLIC_IP}.sslip.io}"
echo "== domain: $DOMAIN"

echo "== service user (non-root; in the docker group so it can start scanner containers)"
id "$SVC_USER" >/dev/null 2>&1 || useradd --system --create-home --home-dir "$STATE" --shell /usr/sbin/nologin "$SVC_USER"
usermod -aG docker "$SVC_USER"
install -d -o "$SVC_USER" -g "$SVC_USER" -m 0750 "$STATE" "$STATE/data"

echo "== code at $COMMIT"
rm -rf "$APP.new"
git clone -q "$REPO" "$APP.new"
git -C "$APP.new" checkout -q --detach "$COMMIT"
git -C "$APP.new" rev-parse HEAD > "$APP.new/DEPLOYED_COMMIT"
rm -rf "$APP.new/.git"
rm -rf "$APP" && mv "$APP.new" "$APP"

echo "== python environment"
python3 -m venv "$APP/venv"
"$APP/venv/bin/pip" install -q --no-cache-dir -r "$APP/backend/requirements.txt"

echo "== semgrep rules (pinned) and offline vulnerability database"
"$APP/venv/bin/python" "$APP/scanner-image/fetch_rules.py"
"$APP/venv/bin/python" "$APP/scanner-image/fetch_osv_db.py" "$STATE/osv-db"
chown -R "$SVC_USER:$SVC_USER" "$STATE/osv-db"

echo "== scanner image"
systemctl enable --now docker
docker build -q -t coderakshak-scanner:dev "$APP/scanner-image"

echo "== settings"
cat > /etc/coderakshak.env <<EOF
CR_SANDBOX_MODE=docker
CR_SCANNER_IMAGE=coderakshak-scanner:dev
CR_DATA_DIR=$STATE/data
CR_DATABASE_URL=sqlite:///$STATE/coderakshak.db
CR_OSV_DB_DIR=$STATE/osv-db
CR_COOKIE_SECURE=true
CR_TRUSTED_PROXY_HOPS=1
CR_SCAN_MEMORY=2g
CR_SCAN_CPUS=2
EOF
chmod 0640 /etc/coderakshak.env && chgrp "$SVC_USER" /etc/coderakshak.env

install -m 0644 "$APP/deploy/oracle-vm/coderakshak-api.service" /etc/systemd/system/
sed "s/{DOMAIN}/$DOMAIN/" "$APP/deploy/oracle-vm/Caddyfile" > /etc/caddy/Caddyfile

echo "== firewall: open 80 and 443 (Oracle's Ubuntu images block them in iptables)"
for port in 80 443; do
  if ! iptables -C INPUT -p tcp --dport "$port" -m state --state NEW -j ACCEPT 2>/dev/null; then
    # insert before the image's final REJECT rule (or at the top if there is none)
    reject_line="$(iptables -L INPUT --line-numbers -n | awk '$2=="REJECT"{print $1; exit}')"
    iptables -I INPUT "${reject_line:-1}" -p tcp --dport "$port" -m state --state NEW -j ACCEPT
  fi
done
netfilter-persistent save

systemctl daemon-reload
systemctl enable coderakshak-api caddy
systemctl restart coderakshak-api caddy

echo "== check"
for i in $(seq 1 30); do
  curl -fsS http://127.0.0.1:8000/api/v1/health && break
  sleep 2
done
echo
echo "Deployed $(cat "$APP/DEPLOYED_COMMIT")"
echo "API: https://$DOMAIN/api/v1/health   (the certificate can take a minute)"
echo "Vercel: set BACKEND_URL=https://$DOMAIN and NEXT_PUBLIC_API_URL=same-origin"

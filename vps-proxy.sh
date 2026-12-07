#!/usr/bin/env bash
# =============================================================================
# vps-proxy.sh - build / check / test a personal proxy VPS from a Linux control host
#
#   Server: Xray VLESS + Reality + xtls-rprx-vision (TCP PROXY_PORT), pinned to XRAY_VERSION
#           Hysteria2, self-signed ECDSA cert pinned by SHA256 fingerprint (UDP PROXY_PORT)
#           optional CDN fallback: Xray VLESS + WebSocket + TLS (TCP CDN_PORT) behind
#           Cloudflare (CDN_DOMAIN, orange cloud, SSL mode Full); origin port only
#           reachable from Cloudflare IP ranges
#   Hardening: ufw (SSH + proxy TCP/UDP + CDN port from Cloudflare only), sshd key-only,
#              fail2ban, BBR, unattended-upgrades
#   Client: out/my-vps.yaml for Clash Verge / mihomo (no skip-cert-verify)
#           nodes my-hy2 / my-vps / my-cdn, AUTO = fallback in CLIENT_AUTO_ORDER
#
# Usage:   ./vps-proxy.sh [-e ENV_FILE] <command>
#   install        full, idempotent setup. Existing UUIDs / Reality keys / short-id /
#                  hy2 password / certificates / WS path are reused, never regenerated.
#                  Xray is (re)installed only if missing or != XRAY_VERSION.
#                  Every changed server file is backed up first to
#                  /root/vps-proxy-backups/ (mode 600).
#   status         read-only report (services, ports, ufw, sshd, fail2ban, BBR, counters)
#   test           3 layers, PASS/FAIL each; exit code != 0 if anything fails
#                    1 server self-test on the VPS (loopback clients, independent of
#                      the control host's network)
#                    2 reachability from this host, judged by the VPS ufw packet counters;
#                      plus: the CDN origin port must NOT be reachable directly
#                    3 end-to-end through a temporary mihomo (downloaded to .cache/),
#                      one run per node (my-vps, my-hy2, my-cdn)
#   client-config  regenerate out/my-vps.yaml from the live server values
#
# Parameters: vps.env next to this script (or -e FILE).
# SSH: BatchMode. Uses SSH_KEY if set, otherwise default keys / ssh-agent
#      (agent forwarding works: ssh -A controlhost, then run this script).
# First-time password login (install only, when no key works): the password is
#      read interactively (read -s) or taken from env VPS_PASSWORD. It is never
#      written to any file.
# Nothing here changes the control host's network, DNS, routes or system proxy.
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="$SCRIPT_DIR/vps.env"
if [[ "${1:-}" == "-e" ]]; then ENV_FILE="$2"; shift 2; fi
CMD="${1:-}"
[[ -f "$ENV_FILE" ]] || { echo "missing $ENV_FILE - copy vps.env.example to vps.env and fill in your values" >&2; exit 2; }
# shellcheck source=/dev/null
source "$ENV_FILE"
: "${HOST:?}" "${DOMAIN:?}"
SSH_PORT="${SSH_PORT:-22}"; SSH_USER="${SSH_USER:-root}"; SSH_KEY="${SSH_KEY:-}"
PROXY_PORT="${PROXY_PORT:-8443}"
REALITY_DEST="${REALITY_DEST:-www.nvidia.com:443}"; REALITY_SNI="${REALITY_SNI:-www.nvidia.com}"
MASQ_URL="${MASQ_URL:-https://www.bing.com/}"
XRAY_VERSION="${XRAY_VERSION:-}"; CDN_DOMAIN="${CDN_DOMAIN:-}"; CDN_PORT="${CDN_PORT:-}"
[[ -n "$CDN_DOMAIN" && -n "$CDN_PORT" ]] && CDN=1 || CDN=0
if (( CDN )); then DEF_ORDER="my-hy2 my-vps my-cdn"; else DEF_ORDER="my-hy2 my-vps"; fi
CLIENT_SERVER="${CLIENT_SERVER:-$DOMAIN}"; CLIENT_AUTO_ORDER="${CLIENT_AUTO_ORDER:-$DEF_ORDER}"
if (( ! CDN )); then CLIENT_AUTO_ORDER="${CLIENT_AUTO_ORDER//my-cdn/}"; fi
TEST_LOCAL_PORT="${TEST_LOCAL_PORT:-17897}"
OUT_DIR="$SCRIPT_DIR/out"; CACHE_DIR="$SCRIPT_DIR/.cache"

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mWARN:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------- ssh wrapper
build_ssh_opts() {
  SSH_OPTS=(-p "$SSH_PORT" -o BatchMode=yes -o ConnectTimeout=15 -o LogLevel=ERROR
            -o StrictHostKeyChecking=accept-new -o ServerAliveInterval=15 -o ControlPath=none)
  if [[ -n "$SSH_KEY" ]]; then
    [[ -f "$SSH_KEY" ]] && SSH_OPTS+=(-i "$SSH_KEY" -o IdentitiesOnly=yes)
  fi
}
build_ssh_opts
# rsh CMD...           run a remote command (every call is a fresh connection)
rsh() { ssh "${SSH_OPTS[@]}" "$SSH_USER@$HOST" "$@"; }
# rbash ARGS... <<'EOF'   run a bash script from stdin on the VPS with positional args
rbash() { local q; q="$(printf '%q ' "$@")"; rsh "bash -s -- $q"; }

# ---------------------------------------------------------------- step 1: key login
ensure_key_login() {
  log "step 1: SSH key login"
  if rsh true 2>/dev/null; then echo "key login works - skipped"; return; fi
  [[ -n "$SSH_KEY" ]] || SSH_KEY="$HOME/.ssh/vps_proxy_ed25519"
  if [[ ! -f "$SSH_KEY" ]]; then
    ssh-keygen -q -t ed25519 -N "" -C "vps-proxy" -f "$SSH_KEY"
    echo "generated $SSH_KEY"
  fi
  local pub pw askdir
  pub="$(cat "$SSH_KEY.pub")"
  pw="${VPS_PASSWORD:-}"
  if [[ -z "$pw" ]]; then read -rsp "Password for $SSH_USER@$HOST (not stored): " pw; echo; fi
  askdir="$(mktemp -d)"; chmod 700 "$askdir"
  # askpass helper prints the password from the environment; the file itself holds no secret
  printf '#!/bin/sh\nprintf "%%s\\n" "$VPS_PW_RT"\n' > "$askdir/askpass"; chmod 700 "$askdir/askpass"
  VPS_PW_RT="$pw" SSH_ASKPASS="$askdir/askpass" SSH_ASKPASS_REQUIRE=force DISPLAY="${DISPLAY:-:0}" \
    setsid -w ssh -p "$SSH_PORT" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=15 \
      -o PreferredAuthentications=password,keyboard-interactive -o PubkeyAuthentication=no \
      "$SSH_USER@$HOST" "umask 077; mkdir -p ~/.ssh; touch ~/.ssh/authorized_keys;
        grep -qxF '$pub' ~/.ssh/authorized_keys || echo '$pub' >> ~/.ssh/authorized_keys;
        chmod 700 ~/.ssh; chmod 600 ~/.ssh/authorized_keys" < /dev/null || { rm -rf "$askdir"; die "password login failed"; }
  rm -rf "$askdir"; pw=""; unset VPS_PASSWORD || true
  build_ssh_opts
  rsh true || die "key login still fails after installing the public key"
  echo "public key installed; key login OK. Put SSH_KEY=$SSH_KEY into $ENV_FILE"
}

# ---------------------------------------------------------------- step 2: survey
survey() {
  log "step 2: survey"
  rbash "$PROXY_PORT" "$CDN_PORT" <<'EOF'
set -euo pipefail
PORT=$1; CPORT=${2:-}
. /etc/os-release; echo "OS: $PRETTY_NAME, kernel $(uname -r)"
echo "--- listening sockets"; ss -tulpn
owner() { ss -H "-$1lpn" "sport = :$2" | grep -o 'users:(("[^"]*"' | awk 'NR==1' | cut -d'"' -f2 || true; }
t=$(owner t $PORT); u=$(owner u $PORT)
if [[ -n "$t" && "$t" != xray ]]; then echo "ERROR: TCP $PORT is used by '$t' - not touching it"; exit 3; fi
if [[ -n "$u" && "$u" != hysteria ]]; then echo "ERROR: UDP $PORT is used by '$u' - not touching it"; exit 3; fi
echo "TCP $PORT: ${t:-free}; UDP $PORT: ${u:-free}"
if [[ -n "$CPORT" ]]; then
  c=$(owner t $CPORT)
  if [[ -n "$c" && "$c" != xray ]]; then echo "ERROR: TCP $CPORT (CDN) is used by '$c' - not touching it"; exit 3; fi
  echo "TCP $CPORT (CDN): ${c:-free}"
fi
export DEBIAN_FRONTEND=noninteractive
dpkg --configure -a
EOF
}

# ---------------------------------------------------------------- step 3: xray
setup_xray() {
  log "step 3: Xray VLESS + Reality (TCP $PROXY_PORT, dest $REALITY_DEST)"
  rbash "$PROXY_PORT" "$REALITY_DEST" "$REALITY_SNI" "$XRAY_VERSION" "$CDN_DOMAIN" "$CDN_PORT" <<'EOF'
set -euo pipefail
PORT=$1; DEST=$2; SNI=$3; XVER=${4:-}; CDOM=${5:-}; CPORT=${6:-}
export DEBIAN_FRONTEND=noninteractive
APT=(apt-get -o DPkg::Lock::Timeout=180 -qq)
PKGS=(); for p in curl openssl python3; do command -v $p >/dev/null || PKGS+=($p); done
if ((${#PKGS[@]})); then "${APT[@]}" update; "${APT[@]}" install -y "${PKGS[@]}"; fi
BK=/root/vps-proxy-backups; install -d -m 700 $BK; TS=$(date +%Y%m%d%H%M%S)

out=$(echo | timeout 15 openssl s_client -connect "$DEST" -servername "$SNI" -tls1_3 -alpn h2 2>/dev/null || true)
if grep -q 'ALPN protocol: h2' <<<"$out" && grep -q 'TLSv1.3' <<<"$out"; then
  echo "dest check OK: $DEST supports TLS1.3 + h2"
else echo "ERROR: $DEST (SNI $SNI) failed the TLS1.3 + h2 check"; exit 4; fi

XINST="https://github.com/XTLS/Xray-install/raw/main/install-release.sh"
VERARGS=(); [[ -n "$XVER" ]] && VERARGS=(--version "$XVER")
if [[ -x /usr/local/bin/xray ]]; then
  CUR="v$(xray version | awk 'NR==1{print $2}')"
  if [[ -n "$XVER" && "$CUR" != "$XVER" ]]; then
    echo "xray $CUR installed, XRAY_VERSION=$XVER -> reinstalling that version (service file kept)"
    bash -c "$(curl -fsSL $XINST)" @ install "${VERARGS[@]}" --no-update-service < /dev/null
  else echo "xray present: $(xray version | awk 'NR==1')"; fi
else
  bash -c "$(curl -fsSL $XINST)" @ install "${VERARGS[@]}" < /dev/null
fi
XUSER=$(systemctl show xray -p User --value); XUSER=${XUSER:-nobody}; XGROUP=$(id -gn "$XUSER")
CFG=/usr/local/etc/xray/config.json
if [[ -n "$CPORT" ]]; then
  CC=/usr/local/etc/xray/cdn.crt; CK=/usr/local/etc/xray/cdn.key
  if [[ -s $CC && -s $CK ]]; then echo "CDN origin certificate present - kept"
  else
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
      -keyout $CK -out $CC -subj "/CN=$CDOM" -addext "subjectAltName=DNS:$CDOM" 2>/dev/null
    echo "generated CDN origin self-signed ECDSA P-256 certificate for $CDOM (10 years)"
  fi
  chown root:"$XGROUP" $CK $CC; chmod 640 $CK; chmod 644 $CC
fi
NEW=$(mktemp --suffix=.json); trap 'rm -f "$NEW"' EXIT
set +e
python3 - "$CFG" "$PORT" "$DEST" "$SNI" "$NEW" "$CPORT" <<'PY'
import json, subprocess, sys
cfg, port, dest, sni, new, cport = sys.argv[1:7]
try: old = json.load(open(cfg))
except Exception: old = None
uuid = priv = sid = cuuid = cpath = None
try:
    ib = [i for i in old["inbounds"] if i.get("streamSettings", {}).get("security") == "reality"][0]
    uuid = ib["settings"]["clients"][0]["id"]
    rs = ib["streamSettings"]["realitySettings"]
    priv = rs["privateKey"]; sid = rs["shortIds"][0]
except Exception: pass
try:
    cb = [i for i in old["inbounds"] if i.get("tag") == "cdn-ws"][0]
    cuuid = cb["settings"]["clients"][0]["id"]; cpath = cb["streamSettings"]["wsSettings"]["path"]
except Exception: pass
run = lambda *a: subprocess.check_output(a, text=True)
gen = []
if not uuid: uuid = run("xray", "uuid").strip(); gen.append("uuid")
if not priv:
    for l in run("xray", "x25519").splitlines():
        if l.lower().startswith("private"): priv = l.split(":", 1)[1].strip()
    gen.append("x25519 keypair")
if not sid: sid = run("openssl", "rand", "-hex", "8").strip(); gen.append("shortId")
inbounds = [{
    "listen": "0.0.0.0", "port": int(port), "protocol": "vless",
    "settings": {"clients": [{"id": uuid, "flow": "xtls-rprx-vision"}], "decryption": "none"},
    "streamSettings": {"network": "tcp", "security": "reality",
      "realitySettings": {"show": False, "target": dest, "xver": 0, "serverNames": [sni],
                          "privateKey": priv, "shortIds": [sid]}},
    "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]}}]
if cport:
    if not cuuid: cuuid = run("xray", "uuid").strip(); gen.append("cdn uuid")
    if not cpath: cpath = "/" + run("openssl", "rand", "-hex", "8").strip(); gen.append("cdn ws path")
    inbounds.append({
      "tag": "cdn-ws", "listen": "0.0.0.0", "port": int(cport), "protocol": "vless",
      "settings": {"clients": [{"id": cuuid}], "decryption": "none"},
      "streamSettings": {"network": "ws", "security": "tls",
        "tlsSettings": {"alpn": ["http/1.1"], "certificates": [
          {"certificateFile": "/usr/local/etc/xray/cdn.crt", "keyFile": "/usr/local/etc/xray/cdn.key"}]},
        "wsSettings": {"path": cpath}},
      "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]}})
d = {
  "log": {"loglevel": "warning", "access": "none"},
  "inbounds": inbounds,
  "outbounds": [{"protocol": "freedom", "tag": "direct"}, {"protocol": "blackhole", "tag": "block"}],
  "routing": {"domainStrategy": "IPIfNonMatch", "rules": [
    {"type": "field", "protocol": ["bittorrent"], "outboundTag": "block"},
    {"type": "field", "ip": ["geoip:private"], "outboundTag": "block"}]}}
with open(new, "w") as f: json.dump(d, f, indent=2); f.write("\n")
print("generated: " + (", ".join(gen) if gen else "nothing (reused existing uuids / keys / shortId / path)"))
sys.exit(10 if d == old else 0)
PY
rc=$?; set -e
if [[ $rc == 10 ]]; then echo "xray config unchanged"
elif [[ $rc == 0 ]]; then
  xray run -test -c "$NEW" | tail -1
  [[ -f $CFG ]] && install -m 600 "$CFG" "$BK/xray-config.json.$TS" && echo "backup: $BK/xray-config.json.$TS"
  install -m 640 -o root -g "$XGROUP" "$NEW" "$CFG"
  systemctl enable xray >/dev/null 2>&1; systemctl restart xray; echo "xray config written, service restarted"
else echo "ERROR: config generation failed"; exit 5; fi
chown root:"$XGROUP" "$CFG"; chmod 640 "$CFG"
xray run -test -c "$CFG" | tail -1
systemctl enable --now xray >/dev/null 2>&1
sleep 1; systemctl is-active xray
for p in $PORT $CPORT; do
  ss -Htlpn "sport = :$p" | grep xray >/dev/null || { echo "ERROR: xray not listening on TCP $p"; exit 6; }
  echo "xray listening on TCP $p"
done
journalctl -u xray -n 20 --no-pager -o cat | grep -iE 'deprecat' | awk '!s[$0]++' | sed 's/^/xray notice: /' || true
EOF
}

# ---------------------------------------------------------------- step 4: hysteria2
setup_hy2() {
  log "step 4: Hysteria2 (UDP $PROXY_PORT, self-signed cert for $DOMAIN)"
  rbash "$PROXY_PORT" "$DOMAIN" "$MASQ_URL" <<'EOF'
set -euo pipefail
PORT=$1; DOMAIN=$2; MASQ=$3
BK=/root/vps-proxy-backups; install -d -m 700 $BK; TS=$(date +%Y%m%d%H%M%S)
if [[ -x /usr/local/bin/hysteria ]]; then echo "hysteria present: $(hysteria version 2>/dev/null | grep -i '^version' | awk 'NR==1')"
else bash <(curl -fsSL https://get.hy2.sh/); fi
D=/etc/hysteria; install -d -m 755 $D
if [[ -s $D/server.crt && -s $D/server.key ]]; then
  echo "certificate present - kept ($(openssl x509 -in $D/server.crt -noout -subject -enddate | tr '\n' ' '))"
  openssl x509 -in $D/server.crt -noout -ext subjectAltName 2>/dev/null | grep "DNS:$DOMAIN" >/dev/null || echo "WARN: existing cert SAN does not contain $DOMAIN"
else
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
    -keyout $D/server.key -out $D/server.crt -subj "/CN=$DOMAIN" -addext "subjectAltName=DNS:$DOMAIN" 2>/dev/null
  echo "generated self-signed ECDSA P-256 certificate (10 years)"
fi
chown root:hysteria $D/server.key $D/server.crt; chmod 640 $D/server.key; chmod 644 $D/server.crt
PW=$(sed -n 's/^  password: "\(.*\)"$/\1/p' $D/config.yaml 2>/dev/null | awk 'NR==1' || true)
if (( ${#PW} >= 20 )); then echo "password: reused existing"
else PW=$(openssl rand -base64 24 | tr -d '=+/'); echo "password: generated new"; fi
NEW=$(mktemp); trap 'rm -f "$NEW"' EXIT
cat > "$NEW" <<YAML
listen: :$PORT

tls:
  cert: /etc/hysteria/server.crt
  key: /etc/hysteria/server.key

auth:
  type: password
  password: "$PW"

masquerade:
  type: proxy
  proxy:
    url: $MASQ
    rewriteHost: true
YAML
if cmp -s "$NEW" $D/config.yaml; then echo "hysteria config unchanged"; CHANGED=0
else
  [[ -f $D/config.yaml ]] && install -m 600 $D/config.yaml "$BK/hysteria-config.yaml.$TS" && echo "backup: $BK/hysteria-config.yaml.$TS"
  install -m 640 -o root -g hysteria "$NEW" $D/config.yaml; CHANGED=1; echo "hysteria config written"
fi
chown root:hysteria $D/config.yaml; chmod 640 $D/config.yaml
systemctl enable hysteria-server >/dev/null 2>&1
if [[ $CHANGED == 1 ]] || ! systemctl is-active -q hysteria-server; then systemctl restart hysteria-server; sleep 3; fi
systemctl is-active hysteria-server
ss -Hulpn "sport = :$PORT" | grep hysteria >/dev/null || { echo "ERROR: hysteria not listening on UDP $PORT"; journalctl -u hysteria-server -n 20 --no-pager; exit 6; }
echo "hysteria listening on UDP $PORT; cert $(openssl x509 -in $D/server.crt -noout -fingerprint -sha256)"
EOF
}

# ---------------------------------------------------------------- step 5: hardening
harden_base() {
  log "step 5a: ufw, fail2ban, BBR, unattended-upgrades"
  rbash "$SSH_PORT" "$PROXY_PORT" "$CDN_PORT" <<'EOF'
set -euo pipefail
SSHP=$1; PORT=$2; CPORT=${3:-}
export DEBIAN_FRONTEND=noninteractive
APT=(apt-get -o DPkg::Lock::Timeout=180 -qq)
BK=/root/vps-proxy-backups; install -d -m 700 $BK; TS=$(date +%Y%m%d%H%M%S)
PKGS=(); for p in ufw fail2ban unattended-upgrades; do dpkg -s $p >/dev/null 2>&1 || PKGS+=($p); done
if ((${#PKGS[@]})); then "${APT[@]}" update; "${APT[@]}" install -y "${PKGS[@]}"; fi
# put_file PATH MODE  (content on stdin) - write only if different, backup first; prints 1 if changed
put_file() { local t; t=$(mktemp); cat > "$t"
  if cmp -s "$t" "$1"; then rm -f "$t"; echo 0; return; fi
  [[ -f $1 ]] && install -m 600 "$1" "$BK/$(basename "$1").$TS"
  install -m "$2" "$t" "$1"; rm -f "$t"; echo 1; }

# ufw: allow SSH first, then enable. If already active, only add allows (never reset).
if [[ "$(ufw status)" == "Status: active"* ]]; then
  ufw allow "$SSHP/tcp" comment ssh; ufw allow "$PORT/tcp" comment xray-reality; ufw allow "$PORT/udp" comment hysteria2
else
  ufw allow "$SSHP/tcp" comment ssh; ufw allow "$PORT/tcp" comment xray-reality; ufw allow "$PORT/udp" comment hysteria2
  ufw default deny incoming; ufw default allow outgoing; ufw --force enable
fi
# CDN origin port: only from Cloudflare's published IPv4 ranges (never from Anywhere)
if [[ -n "$CPORT" ]]; then
  CF=$(curl -fsSL -m 30 https://www.cloudflare.com/ips-v4 | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$' || true)
  [[ $(wc -l <<<"$CF") -ge 5 ]] || { echo "ERROR: could not fetch Cloudflare IPv4 ranges"; exit 8; }
  added=0
  for c in $CF; do
    o=$(ufw allow proto tcp from "$c" to any port "$CPORT" comment cf-cdn)
    [[ "$o" == *Skipping* ]] || added=$((added+1))
  done
  echo "ufw: $(wc -l <<<"$CF") Cloudflare ranges -> $CPORT/tcp ($added added, rest already present)"
  if ufw status | grep -E "^$CPORT/tcp +ALLOW +Anywhere" >/dev/null; then
    ufw delete allow "$CPORT/tcp" >/dev/null; echo "removed a world-open $CPORT/tcp rule"; fi
  stale=$(ufw status | awk -v p="$CPORT/tcp" '$1==p && $2=="ALLOW" {print $3}' | grep -vxF -f <(echo "$CF") || true)
  [[ -z "$stale" ]] || { echo "WARN: $CPORT/tcp allowed from sources not in the current Cloudflare list (left untouched):"; echo "$stale"; }
fi
extra=$(ufw status | awk 'NR>4 && NF' | grep -vE "^($SSHP/tcp|$PORT/tcp|$PORT/udp${CPORT:+|$CPORT/tcp}) " || true)
[[ -z "$extra" ]] || { echo "WARN: other ufw allow rules exist (left untouched):"; echo "$extra"; }

c=$(printf '[sshd]\nenabled = true\nbackend = systemd\nport = %s\nmaxretry = 5\nfindtime = 10m\nbantime = 1h\n' "$SSHP" | put_file /etc/fail2ban/jail.d/sshd-local.conf 644)
systemctl enable fail2ban >/dev/null 2>&1
if [[ $c == 1 ]] || ! systemctl is-active -q fail2ban; then systemctl restart fail2ban; echo "fail2ban (re)started"; else echo "fail2ban unchanged"; fi

c=$(printf 'net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n' | put_file /etc/sysctl.d/99-bbr.conf 644)
[[ $c == 1 ]] && sysctl -q -p /etc/sysctl.d/99-bbr.conf
echo "BBR: $(sysctl -n net.ipv4.tcp_congestion_control) / $(sysctl -n net.core.default_qdisc)"

c=$(printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' | put_file /etc/apt/apt.conf.d/20auto-upgrades 644)
systemctl enable --now unattended-upgrades >/dev/null 2>&1
echo "unattended-upgrades: $(systemctl is-active unattended-upgrades)"
EOF
}

check_password_rejected() {
  local o
  o=$(ssh -p "$SSH_PORT" -o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=accept-new \
        -o PubkeyAuthentication=no -o PreferredAuthentications=password,keyboard-interactive \
        -o IdentitiesOnly=yes -o ControlPath=none "$SSH_USER@$HOST" true 2>&1 || true)
  if grep -q 'Permission denied (publickey)' <<<"$o"; then echo "password login rejected (server offers publickey only)"
  else warn "password login check unexpected: $o"; return 1; fi
}

harden_sshd() {
  log "step 5b: sshd key-only"
  rsh true || die "fresh key login failed - not touching sshd"
  echo "fresh key login OK"
  rbash <<'EOF'
set -euo pipefail
BK=/root/vps-proxy-backups; install -d -m 700 $BK; TS=$(date +%Y%m%d%H%M%S)
grep -qE '^\s*Include\s+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config || { echo "ERROR: sshd_config has no Include of sshd_config.d"; exit 7; }
F=/etc/ssh/sshd_config.d/00-hardening.conf; CH=0
T=$(mktemp); trap 'rm -f "$T"' EXIT
printf '# Key-only login (managed manually; first match wins in sshd)\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin prohibit-password\nPubkeyAuthentication yes\n' > "$T"
if ! cmp -s "$T" "$F"; then [[ -f $F ]] && install -m 600 "$F" "$BK/00-hardening.conf.$TS"; install -m 644 "$T" "$F"; CH=1; fi
for f in /etc/ssh/sshd_config.d/*.conf; do
  [[ "$f" == "$F" ]] && continue
  if grep -Eiq '^\s*((PasswordAuthentication|KbdInteractiveAuthentication|ChallengeResponseAuthentication)\s+yes|PermitRootLogin\s+yes)' "$f"; then
    install -m 600 "$f" "$BK/$(basename "$f").$TS"
    sed -i -E 's/^(\s*(PasswordAuthentication|KbdInteractiveAuthentication|ChallengeResponseAuthentication)\s+)yes/\1no/I; s/^(\s*PermitRootLogin\s+)yes/\1prohibit-password/I' "$f"
    echo "neutralized $f"; CH=1
  fi
done
if [[ $CH == 1 ]]; then
  sshd -t; systemctl reload ssh 2>/dev/null || systemctl reload sshd; echo "sshd config changed, reloaded"
else echo "sshd config unchanged"; fi
sshd -T | grep -Ei '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin) '
sshd -T | grep -i '^passwordauthentication no' >/dev/null || { echo "ERROR: password auth still enabled"; exit 7; }
EOF
  rsh true || die "key login FAILED after sshd change - use the provider console and restore /root/vps-proxy-backups"
  echo "fresh key login after sshd change OK"
  check_password_rejected || true
}

# ---------------------------------------------------------------- step 6: client config
# read live parameters from the VPS into REM_* variables (secrets are never printed)
read_server_params() {
  local k v
  while IFS='=' read -r k v; do
    case "$k" in UUID|SID|SNI|XPORT|PUB|HPORT|HPW|FP) printf -v "REM_$k" '%s' "$v";; esac
  done < <(rbash <<'EOF'
set -euo pipefail
python3 - <<'PY'
import json
d = json.load(open("/usr/local/etc/xray/config.json"))
ib = [i for i in d["inbounds"] if i.get("streamSettings", {}).get("security") == "reality"][0]
rs = ib["streamSettings"]["realitySettings"]
print("UUID=" + ib["settings"]["clients"][0]["id"]); print("SID=" + rs["shortIds"][0])
print("SNI=" + rs["serverNames"][0]); print("XPORT=%d" % ib["port"])
PY
EOF
  )
  # derive the Reality public key on the server (private key never leaves it)
  REM_PUB=$(rbash <<'EOF'
set -euo pipefail
P=$(python3 -c 'import json;d=json.load(open("/usr/local/etc/xray/config.json"));print([i for i in d["inbounds"] if i.get("streamSettings",{}).get("security")=="reality"][0]["streamSettings"]["realitySettings"]["privateKey"])')
xray x25519 -i "$P" | grep -i 'public' | awk 'NR==1' | sed 's/.*:[[:space:]]*//'
EOF
  )
  while IFS='=' read -r k v; do
    case "$k" in HPORT|HPW|FP) printf -v "REM_$k" '%s' "$v";; esac
  done < <(rbash <<'EOF'
set -euo pipefail
echo "HPORT=$(sed -n 's/^listen: *:\([0-9]*\)$/\1/p' /etc/hysteria/config.yaml)"
echo "HPW=$(sed -n 's/^  password: "\(.*\)"$/\1/p' /etc/hysteria/config.yaml | awk 'NR==1')"
echo "FP=$(openssl x509 -in /etc/hysteria/server.crt -noout -fingerprint -sha256 | cut -d= -f2)"
EOF
  )
  for k in UUID SID SNI XPORT PUB HPORT HPW FP; do
    local n="REM_$k"; [[ -n "${!n:-}" ]] || die "could not read $k from the server"
  done
  REM_CUUID=""; REM_CPATH=""; REM_CPORT=""
  if (( CDN )); then
    while IFS='=' read -r k v; do
      case "$k" in CUUID|CPATH|CPORT) printf -v "REM_$k" '%s' "$v";; esac
    done < <(rbash <<'EOF'
set -euo pipefail
python3 - <<'PY'
import json
d = json.load(open("/usr/local/etc/xray/config.json"))
c = [i for i in d["inbounds"] if i.get("tag") == "cdn-ws"]
if c:
    c = c[0]; print("CUUID=" + c["settings"]["clients"][0]["id"])
    print("CPATH=" + c["streamSettings"]["wsSettings"]["path"]); print("CPORT=%d" % c["port"])
PY
EOF
    )
    [[ -n "$REM_CUUID" && -n "$REM_CPATH" ]] || die "CDN_DOMAIN/CDN_PORT set but no cdn-ws inbound on the server (run install)"
  fi
}

# proxies_block SERVER  - the two node definitions
proxies_block() {
  cat <<EOF
proxies:
  - name: my-vps
    type: vless
    server: $1
    port: $REM_XPORT
    uuid: $REM_UUID
    network: tcp
    udp: true
    tls: true
    flow: xtls-rprx-vision
    servername: $REM_SNI
    client-fingerprint: chrome
    reality-opts:
      public-key: $REM_PUB
      short-id: $REM_SID

  - name: my-hy2
    type: hysteria2
    server: $1
    port: $REM_HPORT
    password: "$REM_HPW"
    sni: $DOMAIN
    # SHA256 of /etc/hysteria/server.crt (openssl x509 -noout -fingerprint -sha256), per wiki.metacubex.one
    fingerprint: "$REM_FP"
    alpn:
      - h3
EOF
  if (( CDN )); then
    cat <<EOF

  # CDN fallback via Cloudflare (works even if the VPS IP is blocked); real Cloudflare cert, verified
  - name: my-cdn
    type: vless
    server: $CDN_DOMAIN
    port: $REM_CPORT
    uuid: $REM_CUUID
    udp: true
    tls: true
    servername: $CDN_DOMAIN
    client-fingerprint: chrome
    network: ws
    ws-opts:
      path: $REM_CPATH
      headers:
        Host: $CDN_DOMAIN
EOF
  fi
}

dns_block() {
  cat <<'EOF'
dns:
  enable: true
  ipv6: false
  listen: 127.0.0.1:1053
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - '*.lan'
    - '*.local'
    - '+.msftconnecttest.com'
    - '+.msftncsi.com'
    - 'time.windows.com'
    - '+.ntp.org'
  # plain-IP resolvers used only to bootstrap the DoH hostnames below
  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  # resolve the node domain with real, domestically reachable DNS
  proxy-server-nameserver:
    - https://223.5.5.5/dns-query
    - https://doh.pub/dns-query
  nameserver:
    - https://223.5.5.5/dns-query
    - https://doh.pub/dns-query
  # anti-pollution / anti-leak: foreign results are re-checked via DoH through the proxy
  fallback:
    - https://1.1.1.1/dns-query#PROXY
    - https://8.8.8.8/dns-query#PROXY
  fallback-filter:
    geoip: true
    geoip-code: CN
    geosite:
      - gfw
    ipcidr:
      - 240.0.0.0/4
      - 0.0.0.0/32
EOF
}

client_config() {
  log "step 6: client config -> $OUT_DIR/my-vps.yaml"
  read_server_params
  install -d -m 700 "$OUT_DIR"
  local f="$OUT_DIR/my-vps.yaml" n
  ( umask 077
    {
      cat <<EOF
# Clash Verge (mihomo) profile - personal VPS (generated by vps-proxy.sh)
# Nodes: my-vps = VLESS + Reality + xtls-rprx-vision (TCP $REM_XPORT)
#        my-hy2 = Hysteria2 (UDP $REM_HPORT), self-signed cert pinned by SHA256 fingerprint (no skip-cert-verify)
$( (( CDN )) && echo "#        my-cdn = VLESS + WebSocket + TLS via Cloudflare ($CDN_DOMAIN:$REM_CPORT), fallback if the VPS IP is blocked")

mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
ipv6: false
unified-delay: true
tcp-concurrent: true
find-process-mode: strict

EOF
      dns_block; echo; proxies_block "$CLIENT_SERVER"; echo
      echo "proxy-groups:"
      echo "  # fallback: first healthy node in this order wins (CLIENT_AUTO_ORDER in vps.env)."
      echo "  # my-hy2 first (verified by the user), my-vps = Reality, my-cdn = via Cloudflare (still works if the VPS IP is blocked)"
      echo "  - name: AUTO"; echo "    type: fallback"; echo "    proxies:"
      for n in $CLIENT_AUTO_ORDER; do echo "      - $n"; done
      echo "    url: https://www.gstatic.com/generate_204"; echo "    interval: 300"; echo
      printf '  - name: PROXY\n    type: select\n    proxies:\n      - AUTO\n'
      for n in $CLIENT_AUTO_ORDER; do echo "      - $n"; done
      printf '      - DIRECT\n\n'
      cat <<'EOF'
rules:
  - DOMAIN-SUFFIX,local,DIRECT
  - DOMAIN-SUFFIX,lan,DIRECT
  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve
  - IP-CIDR,169.254.0.0/16,DIRECT,no-resolve
  - IP-CIDR,224.0.0.0/4,DIRECT,no-resolve
  - IP-CIDR6,::1/128,DIRECT,no-resolve
  - IP-CIDR6,fc00::/7,DIRECT,no-resolve
  - IP-CIDR6,fe80::/10,DIRECT,no-resolve
  - GEOSITE,cn,DIRECT
  - GEOIP,CN,DIRECT
  - MATCH,PROXY
EOF
    } > "$f.tmp" && mv "$f.tmp" "$f" )
  chmod 600 "$f"
  echo "written $f (mode 600). Import it into Clash Verge."
}

# ---------------------------------------------------------------- status
cmd_status() {
  rbash "$PROXY_PORT" "$CDN_PORT" <<'EOF'
set -uo pipefail
PORT=$1; CPORT=${2:-}
. /etc/os-release; echo "== host: $(hostname)  $PRETTY_NAME  kernel $(uname -r)"
for s in xray hysteria-server fail2ban unattended-upgrades ssh; do
  printf '%-22s active=%-8s enabled=%s\n' "$s" "$(systemctl is-active $s 2>/dev/null)" "$(systemctl is-enabled $s 2>/dev/null)"; done
echo "== versions: $(xray version 2>/dev/null | awk 'NR==1' | cut -d' ' -f1-2) / hysteria $(hysteria version 2>/dev/null | awk '/^Version/{print $2}')"
echo "== listening"; ss -tulpn | awk 'NR==1 || /:(22|'"$PORT${CPORT:+|$CPORT}"')[[:space:]]/'
echo "== xray inbounds (secrets hidden)"
python3 -c 'import json
for i in json.load(open("/usr/local/etc/xray/config.json"))["inbounds"]:
    s=i.get("streamSettings",{}); print("  tcp/%s %s %s+%s%s" % (i["port"], i["protocol"], s.get("network"), s.get("security"), "  (tag %s, ws path hidden)" % i["tag"] if i.get("tag") else ""))'
echo "== ufw (Cloudflare-range rules for ${CPORT:-n/a}/tcp summarized)"
ufw status verbose | { if [[ -n "$CPORT" ]]; then grep -vE "^$CPORT/tcp .*# cf-cdn"; else cat; fi; }
[[ -n "$CPORT" ]] && echo "  + $(ufw status | grep -cE "^$CPORT/tcp .*# cf-cdn") rules: $CPORT/tcp ALLOW from Cloudflare IPv4 ranges (# cf-cdn)"
echo "== sshd"; sshd -T 2>/dev/null | grep -Ei '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin) '
echo "== fail2ban"; fail2ban-client status sshd 2>/dev/null | sed -n '1,20p'
echo "== BBR: $(sysctl -n net.ipv4.tcp_congestion_control) / qdisc $(sysctl -n net.core.default_qdisc)"
echo "== inbound packet counters (ufw-user-input, IPv4, since last ufw reload)"
for p in $PORT $CPORT; do
  iptables -L ufw-user-input -v -n -x 2>/dev/null | awk -v p="dpt:$p" '($0 ~ p" " || $0 ~ p"$") && ($4=="tcp"||$4=="udp") {c[$4]+=$1; b[$4]+=$2} END {for (k in c) printf "  %s/%s pkts=%s bytes=%s\n", substr(p,5), k, c[k], b[k]}'
done
EOF
}

# ---------------------------------------------------------------- test
RESULTS=(); FAILS=0
result() { RESULTS+=("$(printf '%-4s %-36s %s' "$1" "$2" "$3")"); [[ "$1" == PASS ]] || FAILS=$((FAILS+1)); printf '  -> %s %s: %s\n' "$1" "$2" "$3"; }

test_layer1() {
  log "test layer 1: server self-test on the VPS (loopback, independent of this host's network)"
  local out line
  out=$(rbash "$HOST" "$DOMAIN" <<'EOF'
set -uo pipefail
HOST=$1; DOMAIN=$2
T=$(mktemp -d); chmod 700 "$T"; PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; sleep 0.5; rm -rf "$T"; }
trap cleanup EXIT
freeport() { local p; for p in $(seq "$1" $(( $1 + 50 ))); do [[ -n "$(ss -Htln "sport = :$p")" ]] || { echo "$p"; return; }; done; }
read -r UUID PRIV SID SNI XPORT < <(python3 -c 'import json;d=json.load(open("/usr/local/etc/xray/config.json"));i=[x for x in d["inbounds"] if x.get("streamSettings",{}).get("security")=="reality"][0];r=i["streamSettings"]["realitySettings"];print(i["settings"]["clients"][0]["id"],r["privateKey"],r["shortIds"][0],r["serverNames"][0],i["port"])')
PUB=$(xray x25519 -i "$PRIV" | grep -i public | awk 'NR==1' | sed 's/.*:[[:space:]]*//')
S1=$(freeport 30808)
cat > "$T/x.json" <<J
{"log":{"loglevel":"warning"},"inbounds":[{"listen":"127.0.0.1","port":$S1,"protocol":"socks"}],
 "outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":$XPORT,"users":[{"id":"$UUID","flow":"xtls-rprx-vision","encryption":"none"}]}]},
 "streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"$SNI","fingerprint":"chrome","publicKey":"$PUB","shortId":"$SID"}}}]}
J
xray run -c "$T/x.json" > "$T/x.log" 2>&1 & PIDS+=($!)
HPORT=$(sed -n 's/^listen: *:\([0-9]*\)$/\1/p' /etc/hysteria/config.yaml)
HPW=$(sed -n 's/^  password: "\(.*\)"$/\1/p' /etc/hysteria/config.yaml | awk 'NR==1')
FP=$(openssl x509 -in /etc/hysteria/server.crt -noout -fingerprint -sha256 | cut -d= -f2)
S2=$(freeport 31808)
cat > "$T/h.yaml" <<Y
server: 127.0.0.1:$HPORT
auth: "$HPW"
tls:
  sni: $DOMAIN
  ca: /etc/hysteria/server.crt
  pinSHA256: $FP
socks5:
  listen: 127.0.0.1:$S2
Y
hysteria client -c "$T/h.yaml" > "$T/h.log" 2>&1 & PIDS+=($!)
sleep 3
for t in "reality:$S1:$T/x.log" "hysteria2:$S2:$T/h.log"; do
  IFS=: read -r name sp lf <<<"$t"
  ip=$(curl -s -m 15 -x "socks5h://127.0.0.1:$sp" https://api.ipify.org || true)
  if [[ "$ip" == "$HOST" ]]; then echo "RESULT PASS $name exit-ip=$ip"
  else echo "RESULT FAIL $name exit-ip='${ip}' log: $(grep -iE 'error|fail|fatal' "$lf" | tail -2 | tr '\n' ' ')"; fi
done
EOF
  ) || true
  while IFS= read -r line; do
    [[ "$line" == RESULT* ]] || { echo "  $line"; continue; }
    read -r _ st name rest <<<"$line"; result "$st" "L1 server self-test $name" "$rest"
  done <<<"$out"
  [[ "$out" == *RESULT* ]] || result FAIL "L1 server self-test" "no result from VPS"
}

counters() { rbash "${1:-$PROXY_PORT}" <<'EOF'
iptables -L ufw-user-input -v -n -x 2>/dev/null | awk -v p="dpt:$1" '($0 ~ p" " || $0 ~ p"$") && ($4=="tcp" || $4=="udp") {c[$4]+=$1} END {printf "%d %d\n", c["tcp"], c["udp"]}'
EOF
}

test_layer2() {
  log "test layer 2: reachability from this host (judged by VPS ufw counters, not by local connect)"
  local before after tb ub ta ua ok=0 i
  before=$(counters); read -r tb ub <<<"$before"
  for i in 1 2 3; do timeout 6 bash -c "exec 3<>/dev/tcp/$HOST/$PROXY_PORT" 2>/dev/null && ok=$((ok+1)) || true; done
  for i in 1 2 3; do timeout 3 bash -c "printf 'vps-proxy-probe' > /dev/udp/$HOST/$PROXY_PORT" 2>/dev/null || true; done
  sleep 2
  after=$(counters); read -r ta ua <<<"$after"
  echo "  local TCP connect succeeded $ok/3; VPS counters tcp $tb->$ta, udp $ub->$ua"
  if (( ta - tb >= 3 )); then result PASS "L2 TCP $PROXY_PORT reaches VPS" "+$((ta-tb)) packets"
  elif (( ok > 0 )); then result FAIL "L2 TCP $PROXY_PORT reaches VPS" "local connect OK but only +$((ta-tb)) packets arrived: a transparent proxy on this network is answering"
  else result FAIL "L2 TCP $PROXY_PORT reaches VPS" "+$((ta-tb)) packets, local connect failed"; fi
  if (( ua - ub >= 3 )); then result PASS "L2 UDP $PROXY_PORT reaches VPS" "+$((ua-ub)) packets"
  else result FAIL "L2 UDP $PROXY_PORT reaches VPS" "+$((ua-ub)) packets of 3 sent: UDP blocked/intercepted on the path"; fi
  if (( CDN )); then
    local open code cb ca
    open=$(rsh "ufw status | grep -cE '^$CDN_PORT/tcp +ALLOW( IN)? +Anywhere'" || true)
    read -r cb _ <<<"$(counters "$CDN_PORT")"
    code=$(curl -sk -m 8 -o /dev/null -w '%{http_code}' "https://$HOST:$CDN_PORT/" || true)
    sleep 1; read -r ca _ <<<"$(counters "$CDN_PORT")"
    echo "  direct origin probe https://$HOST:$CDN_PORT -> http_code=$code; cf-rule counter $cb->$ca; world-open rules: ${open:-0}"
    if [[ "${open:-0}" == 0 && "$code" == 000 && "$ca" == "$cb" ]]; then
      result PASS "L2 CDN origin $CDN_PORT closed to public" "no HTTP answer, +0 on Cloudflare-only rules"
    else result FAIL "L2 CDN origin $CDN_PORT closed to public" "http_code=$code, counter +$((ca-cb)), world-open rules=${open:-0}"; fi
  fi
}

get_mihomo() {
  local arch tag url bin="$CACHE_DIR/mihomo"
  install -d -m 700 "$CACHE_DIR"
  if [[ -x "$bin" ]] && "$bin" -v >/dev/null 2>&1; then MIHOMO="$bin"; return 0; fi
  case "$(uname -m)" in x86_64) arch=amd64;; aarch64|arm64) arch=arm64;; *) echo "unsupported arch"; return 1;; esac
  tag=$(curl -fsSL -m 30 -o /dev/null -w '%{url_effective}' https://github.com/MetaCubeX/mihomo/releases/latest | sed 's#.*/tag/##') || return 1
  [[ "$tag" == v* ]] || { echo "cannot determine latest mihomo release"; return 1; }
  url="https://github.com/MetaCubeX/mihomo/releases/download/$tag/mihomo-linux-$arch-$tag.gz"
  echo "  downloading $url"
  curl -fsSL -m 300 "$url" -o "$bin.gz" || { rm -f "$bin.gz"; return 1; }
  gzip -dc "$bin.gz" > "$bin.new" && rm -f "$bin.gz" && chmod 755 "$bin.new" && mv "$bin.new" "$bin"
  "$bin" -v >/dev/null 2>&1 || { echo "downloaded mihomo does not run"; return 1; }
  MIHOMO="$bin"
}

test_layer3() {
  log "test layer 3: end-to-end through a temporary mihomo on this host"
  if ! get_mihomo; then result FAIL "L3 mihomo download" "could not obtain mihomo from GitHub"; return; fi
  echo "  $("$MIHOMO" -v | awk 'NR==1')"
  read_server_params
  local T node pid lp ip i line sp hint=0 nodes="my-vps my-hy2" cb ca
  (( CDN )) && nodes="$nodes my-cdn"
  T=$(mktemp -d); chmod 700 "$T"
  lp="$TEST_LOCAL_PORT"
  while [[ -n "$(ss -Htln "sport = :$lp" 2>/dev/null)" ]]; do lp=$((lp+1)); done
  for node in $nodes; do
    [[ $node == my-cdn ]] && read -r cb _ <<<"$(counters "$CDN_PORT")"
    { printf 'mixed-port: %s\nallow-lan: false\nmode: rule\nlog-level: info\nipv6: false\n' "$lp"
      printf 'dns:\n  enable: true\n  ipv6: false\n  enhanced-mode: redir-host\n  default-nameserver: [223.5.5.5, 119.29.29.29]\n'
      printf '  proxy-server-nameserver: [https://223.5.5.5/dns-query, https://doh.pub/dns-query]\n  nameserver: [https://223.5.5.5/dns-query, https://doh.pub/dns-query]\n'
      proxies_block "$CLIENT_SERVER"; printf 'rules:\n  - MATCH,%s\n' "$node"; } > "$T/$node.yaml"
    install -d -m 700 "$T/home-$node"
    "$MIHOMO" -d "$T/home-$node" -f "$T/$node.yaml" > "$T/$node.log" 2>&1 & pid=$!
    for i in $(seq 1 20); do [[ -n "$(ss -Htln "sport = :$lp")" ]] && break; sleep 0.5; done
    if [[ $node == my-cdn ]]; then echo "  [$node] mihomo PID $pid on 127.0.0.1:$lp, server $CDN_DOMAIN:$CDN_PORT (via Cloudflare)"
    else echo "  [$node] mihomo PID $pid on 127.0.0.1:$lp, server $CLIENT_SERVER"; fi
    ip=$(curl -s -m 20 -x "http://127.0.0.1:$lp" https://api.ipify.org || true)
    echo "  [$node] exit IP: '${ip}'"
    echo "  [$node] generate_204 x5 (code connect starttransfer total, seconds):"
    for i in 1 2 3 4 5; do
      curl -x "http://127.0.0.1:$lp" -o /dev/null -s -m 20 -w '    %{http_code} %{time_connect} %{time_starttransfer} %{time_total}\n' https://www.gstatic.com/generate_204 || true
    done
    if [[ "$ip" == "$HOST" ]]; then
      for i in 1 2; do
        sp=$(curl -x "http://127.0.0.1:$lp" -o /dev/null -s -m 120 -w '%{speed_download}' 'https://speed.cloudflare.com/__down?bytes=50000000' || true)
        echo "  [$node] download 50MB run $i: $(awk -v s="${sp:-0}" 'BEGIN{printf "%.2f MB/s", s/1048576}')"
      done
      result PASS "L3 end-to-end $node" "exit IP $ip"
    else
      echo "  [$node] mihomo log (key lines):"
      grep -iE 'level=(warn|error|fatal)' "$T/$node.log" | sed 's/^/    /' | tail -6 || true
      result FAIL "L3 end-to-end $node" "exit IP '${ip}' != $HOST"; hint=1
    fi
    if [[ $node == my-cdn ]]; then
      read -r ca _ <<<"$(counters "$CDN_PORT")"; echo "  [$node] VPS Cloudflare-rule counter $CDN_PORT/tcp: $cb -> $ca"
      grep -oE 'http status [0-9]+|status code [0-9]+|bad status[^"]*|52[0-9]' "$T/$node.log" | sort | uniq -c | head -3 | sed 's/^/    /' || true
    fi
    kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true
  done
  if (( hint )); then
    warn "end-to-end failed. Possible causes: (a) the control host's network has a transparent proxy / UDP filtering - Layer 1 shows whether the server itself works, retest from another network; (b) Xray server version incompatible with mihomo's REALITY client (mihomo 1.19.34 fails against Xray v26.10+) - check XRAY_VERSION in vps.env; (c) for my-cdn: Cloudflare SSL mode must be Full, WebSockets enabled, DNS record proxied (orange cloud)."
  fi
  [[ -f "$OUT_DIR/my-vps.yaml" ]] || client_config >/dev/null
  install -d -m 700 "$CACHE_DIR/mihomo-home"
  if line=$("$MIHOMO" -t -d "$CACHE_DIR/mihomo-home" -f "$OUT_DIR/my-vps.yaml" 2>&1); then
    result PASS "L3 mihomo -t out/my-vps.yaml" "$(tail -1 <<<"$line")"
  else
    echo "$line" | grep -iE 'error|fatal' | tail -5 | sed 's/^/    /'
    result FAIL "L3 mihomo -t out/my-vps.yaml" "$(tail -1 <<<"$line")"
  fi
  rm -rf "$T"
}

cmd_test() {
  rsh true || die "cannot ssh to $HOST"
  test_layer1; test_layer2; test_layer3
  echo; log "summary"; printf '  %s\n' "${RESULTS[@]}"
  if (( FAILS )); then echo "  $FAILS check(s) FAILED"; exit 1; fi
  echo "  all checks passed"
}

cmd_install() {
  ensure_key_login
  survey
  setup_xray
  setup_hy2
  harden_base
  rsh true || die "fresh key login failed after firewall step"
  echo "fresh key login after firewall OK"
  harden_sshd
  client_config
  log "install finished. Run '$0 status' and '$0 test'."
}

case "$CMD" in
  install) cmd_install ;;
  status) rsh true || die "cannot ssh to $HOST"; cmd_status ;;
  test) cmd_test ;;
  client-config) rsh true || die "cannot ssh to $HOST"; client_config ;;
  *) sed -n '2,30p' "$0"; exit 2 ;;
esac

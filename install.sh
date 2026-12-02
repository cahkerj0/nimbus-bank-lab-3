#!/usr/bin/env bash
# Install the Nimbus Bank lab app on a fresh server.
#
#   sudo ./install.sh              # systemd, listens on 0.0.0.0:3000
#   sudo PORT=8080 ./install.sh    # different port
#   sudo ./install.sh --docker     # docker compose instead of systemd
#
# Requires: Node.js >= 22.5 (or Docker). Nothing else — no npm install.
set -euo pipefail

PORT="${PORT:-3000}"
BIND="${BIND:-0.0.0.0}"
PREFIX="${PREFIX:-/opt/nimbus-bank}"
DATA_DIR="${DATA_DIR:-/var/lib/nimbus-bank}"
SERVICE_USER="${SERVICE_USER:-nimbus}"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

say() { printf '\033[1m==>\033[0m %s\n' "$*"; }
die() { printf '\033[31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

if [ "${1:-}" = "--docker" ]; then
  command -v docker >/dev/null || die "docker not found"
  say "Building and starting with docker compose"
  cd "$SRC_DIR"
  NIMBUS_PORT="$PORT" docker compose up -d --build
  say "Waiting for health..."
  for i in $(seq 1 30); do
    if docker compose ps --format json 2>/dev/null | grep -q '"Health":"healthy"'; then break; fi
    sleep 1
  done
  docker compose ps
  say "Nimbus Bank lab is up at http://<server>:$PORT/demo-console"
  exit 0
fi

say "Checking runtime"
command -v node >/dev/null || die "node not found — install Node.js >= 22.5 first"
NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]')"
NODE_MINOR="$(node -p 'process.versions.node.split(".")[1]')"
if [ "$NODE_MAJOR" -lt 22 ] || { [ "$NODE_MAJOR" -eq 22 ] && [ "$NODE_MINOR" -lt 5 ]; }; then
  die "Node $(node -v) is too old — node:sqlite needs >= 22.5.0"
fi
say "Node $(node -v) OK"

say "Installing to $PREFIX"
install -d -m 0755 "$PREFIX"
install -m 0644 "$SRC_DIR/package.json" "$PREFIX/package.json"
install -m 0644 "$SRC_DIR/server.js"    "$PREFIX/server.js"
install -m 0755 "$SRC_DIR/test-lab.sh"  "$PREFIX/test-lab.sh" 2>/dev/null || true
install -d -m 0750 "$DATA_DIR"

# Optional companions. The WAF stub is rehearsal-only, but a lab box that was
# installed without it cannot rehearse the edge beats, and the docs told the
# reader to run a file that was not there. Copy whatever ships in the tarball.
for f in waf-stub.js test-waf-stub.sh README.md EDGE-INTEGRATION.md RUN-OF-SHOW.md; do
  [ -f "$SRC_DIR/$f" ] || continue
  case "$f" in
    *.sh) install -m 0755 "$SRC_DIR/$f" "$PREFIX/$f" ;;
    *)    install -m 0644 "$SRC_DIR/$f" "$PREFIX/$f" ;;
  esac
done

if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
  say "Creating service user $SERVICE_USER"
  useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
fi
say "Seeding database (idempotent)"
DB_PATH="$DATA_DIR/nimbus.db" node "$PREFIX/server.js" --seed-only

# Ownership must be fixed AFTER seeding, not before. The seed step runs as
# root and creates nimbus.db owned by root:root with mode 0644. The service
# itself runs as $SERVICE_USER, so it can read the file but every write fails
# with "attempt to write a readonly database" — which surfaces to the user as
# a blanket 500 {"ok":false,"error":"internal error"} on the only endpoint
# that writes (/api/pay), while the read-only pages keep working and make the
# install look healthy.
chown -R "$SERVICE_USER:$SERVICE_USER" "$DATA_DIR"
chmod 0750 "$DATA_DIR"
[ -f "$DATA_DIR/nimbus.db" ] && chmod 0640 "$DATA_DIR/nimbus.db"

# Refuse to install onto a port that already belongs to another process. The
# installer used to report "Health OK" while an unrelated service answered a
# 404 on that port, and the app itself died with EADDRINUSE in its own log.
if command -v ss >/dev/null 2>&1; then
  # `|| true` is required: under `set -euo pipefail` a grep that matches
  # nothing aborts the installer silently right here.
  holder="$(ss -ltnp 2>/dev/null | grep ":$PORT " | head -1 || true)"
  if [ -n "$holder" ]; then
    # ss reports the process NAME ("node-MainThread"), not its command line,
    # so ask ps for the real cmdline before deciding this is a foreign service.
    holder_pid="$(printf '%s' "$holder" | grep -oE 'pid=[0-9]+' | head -1 | cut -d= -f2 || true)"
    holder_cmd=""
    [ -n "$holder_pid" ] && holder_cmd="$(ps -p "$holder_pid" -o args= 2>/dev/null || true)"
    if ! printf '%s' "$holder_cmd" | grep -q "$PREFIX/server.js"; then
      printf '\033[31mERROR:\033[0m port %s is already in use by another process:\n  %s\n  cmd: %s\n' \
        "$PORT" "$holder" "${holder_cmd:-unknown}" >&2
      printf 'Pick another port: sudo PORT=8080 ./install.sh\n' >&2
      exit 1
    fi
  fi
fi

if [ ! -d /run/systemd/system ]; then
  say "systemd not available — writing a standalone launcher instead"
  # Run as the service user here too. Starting as root would silently mask the
  # exact permission bug that bites the systemd path on a real server, so a
  # sandbox test would pass while the production install returns 500.
  cat > "$PREFIX/run.sh" <<RUN
#!/usr/bin/env bash
export PORT=$PORT HOST=$BIND DB_PATH=$DATA_DIR/nimbus.db VULN_MODE=on
if [ "\$(id -u)" = "0" ] && id -u $SERVICE_USER >/dev/null 2>&1; then
  exec su -s /bin/sh $SERVICE_USER -c "exec $(command -v node) $PREFIX/server.js"
fi
exec $(command -v node) $PREFIX/server.js
RUN
  chmod 0755 "$PREFIX/run.sh"
  chown -R "$SERVICE_USER:$SERVICE_USER" "$PREFIX" 2>/dev/null || true
  # Re-running the installer must replace the running instance, not fight it
  # for the port. Match on the install prefix so other node apps are spared.
  pkill -f "node $PREFIX/server.js" 2>/dev/null && { say "Stopped previous instance"; sleep 1; }
  setsid "$PREFIX/run.sh" > "$DATA_DIR/nimbus.log" 2>&1 &
  sleep 2
  # Identity check, not just a status code: a foreign service on this port
  # would answer something, and a bare "200" is not proof it is our app.
  health="$(curl -s --max-time 3 "http://127.0.0.1:$PORT/api/health" || true)"
  if printf '%s' "$health" | grep -q '"ok":true'; then
    say "Health OK — started via $PREFIX/run.sh"
    printf '  %s\n' "$health"
  else
    say "Health check failed (got: ${health:0:80}) — see $DATA_DIR/nimbus.log"
  fi
  # A read-only database still answers /api/health and every read-only page,
  # so health alone cannot prove the install works. Exercise the one endpoint
  # that writes and fail loudly if it does not answer {"ok":true}. Evaluated
  # unconditionally: chaining behind `curl &&` makes a dead app skip the probe
  # and report success, which is how this bug stayed hidden the first time.
  jar="$(mktemp)"
  curl -s -c "$jar" -o /dev/null --max-time 5 -H 'content-type: application/json' \
    -d '{"username":"dthompson","password":"nimbus2025"}' "http://127.0.0.1:$PORT/api/login" || true
  write_probe="$(curl -s -b "$jar" --max-time 5 -H 'content-type: application/json' \
    -d '{"from_account":1,"to_account":4,"amount":1}' "http://127.0.0.1:$PORT/api/pay" || true)"
  if ! printf '%s' "$write_probe" | grep -q '"ok":true'; then
    rm -f "$jar"
    printf '\033[31mERROR:\033[0m the app is not serving writes on port %s\n' "$PORT" >&2
    printf '  /api/pay answered: %s\n' "${write_probe:0:120}" >&2
    printf '  check ownership: ls -l %s/nimbus.db\nexpected owner: %s\n' "$DATA_DIR" "$SERVICE_USER" >&2
    tail -6 "$DATA_DIR/nimbus.log" >&2 || true
    exit 1
  fi
  # Undo the probe so repeated installs do not drift the demo balances.
  curl -s -b "$jar" -o /dev/null --max-time 5 -H 'content-type: application/json' \
    -d '{"from_account":1,"to_account":4,"amount":-1}' "http://127.0.0.1:$PORT/api/pay" || true
  rm -f "$jar"
  cat <<DONE

Nimbus Bank lab installed (no systemd).

  demo console : http://<server>:$PORT/demo-console
  start        : $PREFIX/run.sh &
  logs         : $DATA_DIR/nimbus.log
  verify       : $PREFIX/test-lab.sh http://127.0.0.1:$PORT
  WARNING      : intentionally vulnerable. Never expose to the internet.

DONE
  exit 0
fi

say "Writing systemd unit"
cat > /etc/systemd/system/nimbus-bank.service <<UNIT
[Unit]
Description=Nimbus Bank lab (intentionally vulnerable demo app)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$SERVICE_USER
WorkingDirectory=$PREFIX
Environment=PORT=$PORT
Environment=HOST=$BIND
Environment=DB_PATH=$DATA_DIR/nimbus.db
Environment=VULN_MODE=on
ExecStart=$(command -v node) $PREFIX/server.js
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$DATA_DIR

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now nimbus-bank.service
sleep 1
systemctl --no-pager --lines=0 status nimbus-bank.service || true

say "Smoke test"
for i in $(seq 1 20); do
  code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/api/health" || true)"
  [ "$code" = "200" ] && break
  sleep 1
done
if [ "$code" = "200" ]; then
  say "Health OK"
  curl -s "http://127.0.0.1:$PORT/api/health"; echo
else
  die "health check failed — journalctl -u nimbus-bank -n 50"
fi

# Same write probe as the no-systemd path: health is read-only, so a database
# the service user cannot write still looks healthy until someone pays.
jar="$(mktemp)"
curl -s -c "$jar" -o /dev/null --max-time 5 -H 'content-type: application/json' \
  -d '{"username":"dthompson","password":"nimbus2025"}' "http://127.0.0.1:$PORT/api/login" || true
write_probe="$(curl -s -b "$jar" --max-time 5 -H 'content-type: application/json' \
  -d '{"from_account":1,"to_account":4,"amount":1}' "http://127.0.0.1:$PORT/api/pay" || true)"
if ! printf '%s' "$write_probe" | grep -q '"ok":true'; then
  rm -f "$jar"
  die "the app is not serving writes on port $PORT (answered: ${write_probe:0:80}) — check ownership of $DATA_DIR/nimbus.db, expected $SERVICE_USER"
fi
curl -s -b "$jar" -o /dev/null --max-time 5 -H 'content-type: application/json' \
  -d '{"from_account":1,"to_account":4,"amount":-1}' "http://127.0.0.1:$PORT/api/pay" || true
rm -f "$jar"

cat <<DONE

Nimbus Bank lab installed.

  demo console : http://<server>:$PORT/demo-console
  login page   : http://<server>:$PORT/login
  health       : http://<server>:$PORT/api/health
  credentials  : dthompson / nimbus2025
  database     : $DATA_DIR/nimbus.db

  verify       : $PREFIX/test-lab.sh http://127.0.0.1:$PORT
  logs         : journalctl -u nimbus-bank -f
  stop         : systemctl disable --now nimbus-bank
  WARNING      : intentionally vulnerable. Never expose to the internet.

DONE

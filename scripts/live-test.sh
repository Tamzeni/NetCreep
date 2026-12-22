#!/bin/sh
# Captures real traffic the way an install does: the web interface as you, the agent as root, one database.
# Needs sudo without a password, so it is made for CI. Usage: scripts/live-test.sh [python]
set -eu
cd "$(dirname "$0")/.."
python=${1:-.venv/bin/python}
NETCREEP_DATA_DIR=$(mktemp -d)/data; export NETCREEP_DATA_DIR
log=$NETCREEP_DATA_DIR/agent.log

agent() { sudo env NETCREEP_DATA_DIR="$NETCREEP_DATA_DIR" "$python" manage.py agent; }
ask() { "$python" manage.py shell -v 0 -c "from monitor.models import *; $1"; }
until_true() { # what, expression
  for _ in $(seq 30); do
    curl -s -o /dev/null http://example.com/ || true
    [ "$(ask "print(bool($2))")" = True ] && { echo "ok    $1"; return; }
    sleep 1
  done
  echo "FAIL  $1"; ask "print(AgentStatus.objects.values(), Site.objects.values('name', 'seen_in'))"; cat "$log"; exit 1
}
stop() { sudo pkill -TERM -f "manage.py agent" || true; kill "$web" 2>/dev/null || true; }
trap stop EXIT

"$python" manage.py migrate -v 0
NETCREEP_LISTEN=127.0.0.1:8123 "$python" manage.py web & web=$!
agent > "$log" 2>&1 &

until_true "packets are stored" "Packet.objects.exists()"
until_true "a site name is read off the wire" "Site.objects.filter(name='example.com').exists()"
until_true "this machine is met as a device" "Device.objects.exists()"
until_true "the agent reports speed and interface" "(s := AgentStatus.load()).running and s.capturing and s.live and not s.error"

ask "Config.objects.update(bpf='udp port 9')"
sleep 5; before=$(ask "print(Packet.objects.count())"); curl -s -o /dev/null http://example.com/; sleep 3
[ "$(ask "print(Packet.objects.count())")" = "$before" ] || { echo "FAIL  the capture filter is ignored"; cat "$log"; exit 1; }
echo "ok    the capture filter works"
ask "Config.objects.update(bpf='not a filter')"
until_true "a broken filter is reported" "AgentStatus.load().error"
ask "Config.objects.update(bpf='', paused=True)"
until_true "capture pauses" "(s := AgentStatus.load()).running and not s.capturing and not s.error"
ask "Config.objects.update(paused=False)"
until_true "capture resumes" "AgentStatus.load().capturing"

if agent >/dev/null 2>&1; then echo "FAIL  a second agent started"; exit 1; fi
echo "ok    a second agent refuses to start"
[ -z "$(sudo find "$NETCREEP_DATA_DIR" -user root ! -name agent.log)" ] || { echo "FAIL  root owns:"; sudo ls -la "$NETCREEP_DATA_DIR"; exit 1; }
echo "ok    nothing is left owned by root"
curl -sf -o /dev/null http://127.0.0.1:8123/login/ && echo "ok    the web interface answers meanwhile"

sudo pkill -TERM -f "manage.py agent"
until_true "the agent stops cleanly" "not AgentStatus.load().heartbeat"
if grep -E "Traceback|failed" "$log"; then cat "$log"; exit 1; fi

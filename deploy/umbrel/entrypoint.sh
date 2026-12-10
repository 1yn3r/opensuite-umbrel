#!/usr/bin/env bash
# A single shared desktop. Authentication is provided by Umbrel's app_proxy.
set -euo pipefail
umask 077
mkdir -p "$HOME/.opensuite" "$HOME/projects" "$HOME/.config"
if [ ! -w "$HOME" ]; then
    echo "Persistent /data must be writable by UID:GID 1000:1000." >&2
    exit 1
fi
PIDS=()
cleanup() {
    trap - EXIT INT TERM
    for pid in "${PIDS[@]}"; do kill -TERM "$pid" 2>/dev/null || true; done
    for pid in "${PIDS[@]}"; do wait "$pid" 2>/dev/null || true; done
}
trap cleanup EXIT
trap 'exit 0' INT TERM

Xvfb "$DISPLAY" -screen 0 1440x900x24 -nolisten tcp -ac &
PIDS+=("$!")
ready=false
for ((i=0; i<100; i++)); do
    if xdpyinfo >/dev/null 2>&1; then ready=true; break; fi
    kill -0 "${PIDS[0]}" 2>/dev/null || { echo 'Xvfb exited.' >&2; exit 1; }
    sleep 0.1
done
$ready || { echo 'Xvfb did not become ready.' >&2; exit 1; }
openbox &
PIDS+=("$!")
# Never publish raw VNC, the interception proxy, or the engine API.
x11vnc -display "$DISPLAY" -localhost -rfbport 5900 -forever -shared -nopw &
PIDS+=("$!")
websockify --web=/usr/share/novnc 6080 127.0.0.1:5900 &
PIDS+=("$!")
/opt/opensuite/run.sh &
PIDS+=("$!")
# A failed component must fail the container, rather than serve a blank desktop.
set +e
wait -n "${PIDS[@]}"
status=$?
set -e
exit "$status"
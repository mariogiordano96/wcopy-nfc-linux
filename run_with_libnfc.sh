#!/bin/bash
# Set up the PN532-over-UART bridge for the wCopy reader and run a libnfc-based
# tool (nfc-list, mfoc, mfcuk, ...) against it.

usage() {
    cat <<'EOF'
Usage: run_with_libnfc.sh <comando-libnfc> [argomenti...]

Crea una coppia di PTY virtuali, avvia pn532_bridge.py per tradurre il
protocollo PN532-su-UART di libnfc nel nostro framing USB-HID, e lancia
il comando passato con LIBNFC_DEFAULT_DEVICE impostata di conseguenza.
Richiede libnfc-bin/libnfc-dev/mfoc installati (apt) e il device collegato.

Esempi:
  ./run_with_libnfc.sh nfc-list
  ./run_with_libnfc.sh mfoc -O dump.mfd
  ./run_with_libnfc.sh mfcuk -C -R 0:A -v 2
EOF
}

if [[ $# -eq 0 || "$1" == "-h" || "$1" == "--help" ]]; then
    usage
    exit 0
fi

set -e
cd "$(dirname "$0")"

PTY_LIBNFC=/tmp/wcopy_pty_libnfc
PTY_BRIDGE=/tmp/wcopy_pty

rm -f "$PTY_LIBNFC" "$PTY_BRIDGE"
socat -d -d "pty,raw,echo=0,link=$PTY_LIBNFC" "pty,raw,echo=0,link=$PTY_BRIDGE" > /tmp/socat.log 2>&1 &
SOCAT_PID=$!

cleanup() {
    kill "$BRIDGE_PID" "$SOCAT_PID" 2>/dev/null
}
trap cleanup EXIT

sleep 1
python3 pn532_bridge.py "$PTY_BRIDGE" > /tmp/bridge.log 2>&1 &
BRIDGE_PID=$!

sleep 2
if ! kill -0 "$BRIDGE_PID" 2>/dev/null; then
    echo "Bridge failed to start, see /tmp/bridge.log:" >&2
    cat /tmp/bridge.log >&2
    exit 1
fi

LIBNFC_DEFAULT_DEVICE="pn532_uart:$PTY_LIBNFC" "$@"

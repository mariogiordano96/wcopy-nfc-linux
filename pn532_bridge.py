#!/usr/bin/env python3
"""Bridge a standard PN532-over-UART connection (what libnfc's pn532_uart
driver expects) to our wCopy reader's USB-HID-wrapped PN532 passthrough.

Run with a PTY pair (e.g. via socat) where this script owns one end and
libnfc/mfoc is pointed at the other end via NFC_DEVICE=pn532_uart:<path>.
"""
import os
import sys
import argparse

from nfc_read import Reader

ACK_FRAME = bytes([0x00, 0x00, 0xff, 0x00, 0xff, 0x00])

# The wCopy firmware only answers a whitelist of PN532 commands (the ones its
# own software actually uses). libnfc needs a couple of others purely as a
# "is anyone there" probe / session cleanup; they don't touch the RF field,
# so we can answer them locally with the genuine PN532 response instead of
# forwarding to hardware (which would just time out).
SPOOFED_RESPONSES = {
    0x14: bytes([0xd5, 0x15]),              # SAMConfiguration -> ack, no data
    0x52: bytes([0xd5, 0x53, 0x00]),        # InRelease -> status 0 (success)
    0x16: bytes([0xd5, 0x17, 0x00]),        # PowerDown -> status 0 (success)
}


def build_pn532_frame(tfi_pd):
    length = len(tfi_pd)
    lcs = (-length) & 0xff
    dcs = (-sum(tfi_pd)) & 0xff
    return bytes([0x00, 0x00, 0xff, length, lcs]) + tfi_pd + bytes([dcs, 0x00])


def parse_pn532_frame(buf):
    """Return (tfi_pd, remaining_buf) if a full frame is found at the start
    of buf (after skipping any leading noise/wakeup bytes), else (None, buf)."""
    idx = buf.find(bytes([0x00, 0x00, 0xff]))
    if idx < 0:
        return None, buf[-2:] if len(buf) > 2 else buf  # keep a little tail in case of split marker
    if len(buf) < idx + 5:
        return None, buf[idx:]
    length = buf[idx + 3]
    if length == 0:
        # ACK or NACK frame sent by the host (e.g. libnfc cancelling a command)
        frame_len = idx + 6
        if len(buf) < frame_len:
            return None, buf[idx:]
        return b"", buf[frame_len:]
    frame_len = idx + 5 + length + 1 + 1
    if len(buf) < frame_len:
        return None, buf[idx:]
    tfi_pd = buf[idx + 5: idx + 5 + length]
    return tfi_pd, buf[frame_len:]


def main():
    ap = argparse.ArgumentParser(
        description="Bridge a standard PN532-over-UART connection (what libnfc's pn532_uart "
                     "driver expects) to the wCopy reader's USB-HID-wrapped PN532 passthrough, "
                     "so libnfc tools (nfc-list, mfoc, mfcuk...) can talk to it.",
        epilog="Normally launched for you by run_with_libnfc.sh, which also sets up the\n"
               "socat PTY pair and the LIBNFC_DEFAULT_DEVICE environment variable.\n"
               "\n"
               "Manual usage:\n"
               "  socat -d -d pty,raw,echo=0,link=/tmp/a pty,raw,echo=0,link=/tmp/b &\n"
               "  %(prog)s /tmp/b &\n"
               "  LIBNFC_DEFAULT_DEVICE=pn532_uart:/tmp/a nfc-list\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("pty", nargs="?", default="/tmp/wcopy_pty",
                     help="path of the PTY end this script should read/write "
                          "(default /tmp/wcopy_pty)")
    ap.add_argument("--dev", default="/dev/hidraw1", help="HID device path (default /dev/hidraw1)")
    args = ap.parse_args()
    pty_path = args.pty

    r = Reader(args.dev)
    print("Syncing with wCopy reader...", file=sys.stderr)
    if not r.sync():
        sys.exit("FAILED to sync with device")
    r.init_handshake()
    print(f"Synced (seq=0x{r.seq:04x}). Bridge ready on {pty_path}", file=sys.stderr)

    fd = os.open(pty_path, os.O_RDWR)
    buf = b""
    try:
        while True:
            chunk = os.read(fd, 4096)
            if not chunk:
                continue
            buf += chunk
            while True:
                tfi_pd, buf = parse_pn532_frame(buf)
                if tfi_pd is None:
                    break
                if tfi_pd == b"":
                    continue  # ACK/NACK from host, nothing to relay
                print(f">> {tfi_pd.hex()}", file=sys.stderr)
                cmd = tfi_pd[1] if len(tfi_pd) > 1 else None
                os.write(fd, ACK_FRAME)
                if cmd == 0x00 and len(tfi_pd) > 2 and tfi_pd[2] == 0x00:
                    # Diagnose / communication line test: echo back NumTst + InParam
                    resp = bytes([0xd5, 0x01]) + tfi_pd[2:] + b"\x90\x00"
                    print("   (spoofed locally: Diagnose echo)", file=sys.stderr)
                elif cmd in SPOOFED_RESPONSES:
                    resp = SPOOFED_RESPONSES[cmd] + b"\x90\x00"
                    print("   (spoofed locally, not sent to device)", file=sys.stderr)
                else:
                    resp = r._pn532(tfi_pd, timeout=2.0)
                if resp is None:
                    print("   (timeout, no response from device)", file=sys.stderr)
                    continue
                # the wCopy firmware appends a non-standard trailing "90 00" to
                # every response; strip it to get the genuine PN532 frame back
                if len(resp) >= 2 and resp[-2:] == b"\x90\x00":
                    resp = resp[:-2]
                print(f"<< {resp.hex()}", file=sys.stderr)
                os.write(fd, build_pn532_frame(resp))
    finally:
        os.close(fd)
        r.close()


if __name__ == "__main__":
    main()

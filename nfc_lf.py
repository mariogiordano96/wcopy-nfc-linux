#!/usr/bin/env python3
"""Read 125 kHz EM4100 / T5577 ID cards on the wCopy reader.

Protocol found live on an NSR106-HIDIC (0416:b030):
  send  FF 00 65 05 1E 48 E8 01 00 81 01 18 01   (0x65 = 125 kHz poll, 0x1E848 = 125000 Hz)
  reply 00                                           -> no card
  reply 05 <5 bytes>                                 -> card present, 5-byte ID
No card authentication and no write commands are used here.
"""
import argparse
import os
import select
import sys

from nfc_read import Reader, DEV

LF_POLL = bytes.fromhex("ff0065051e48e8010081011801")


def read_lf_id(r, timeout=1.5, attempts=3):
    """Return the 5-byte ID of a 125 kHz card, or None if no card is present."""
    for _ in range(attempts):
        resp = r._send(LF_POLL, timeout=timeout)
        if resp is None:
            continue
        length = resp[1]
        content = resp[4:length - 2]
        if len(content) >= 6 and content[0] == 0x05:
            return bytes(content[1:6])
    return None


def main():
    ap = argparse.ArgumentParser(
        description="Read a 125 kHz EM4100 / T5577 ID card on the wCopy reader.",
    )
    ap.add_argument("--dev", default=DEV, help=f"HID device path (default {DEV})")
    args = ap.parse_args()

    r = Reader(args.dev)
    try:
        print("Syncing with device...")
        if not r.sync():
            sys.exit("FAILED: could not sync with device (is it freshly plugged in?)")
        print("Polling 125 kHz field...")
        card_id = read_lf_id(r)
        if card_id is None:
            print("No 125 kHz card detected.")
            return
        hex_id = card_id.hex().upper()
        print(f"125 kHz ID: {hex_id}")
        print(f"Decimal:    {int.from_bytes(card_id, 'big'):010d}")
    finally:
        r.close()


if __name__ == "__main__":
    main()

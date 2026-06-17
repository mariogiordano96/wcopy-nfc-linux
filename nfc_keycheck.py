#!/usr/bin/env python3
"""Try a dictionary of well-known public Mifare Classic default keys against
every sector of the card on the wCopy reader, reporting which key (if any)
authenticates each sector. Same technique used by mfoc/Proxmark3 for testing
known-weak/default keys on your own cards.
"""
import sys
import argparse
from nfc_read import Reader, sync_and_handshake

# Standard publicly-known Mifare Classic default/common keys (mfoc-style dictionary)
KNOWN_KEYS = [
    "FFFFFFFFFFFF",  # factory default
    "A0A1A2A3A4A5",  # NFC Forum / common transport default
    "D3F7D3F7D3F7",  # common NDEF default key B
    "000000000000",  # all-zero
    "B0B1B2B3B4B5",
    "4D3A99C351DD",
    "1A982C7E459A",
    "AABBCCDDEEFF",
    "714C5C886E97",
    "587EE5F9350F",
    "A0478CC39091",
    "533CB6C723F6",
    "8FD0A4F256E9",
]


def main():
    ap = argparse.ArgumentParser(
        description="Try a dictionary of well-known public Mifare Classic default keys "
                     "against every sector of the card on the wCopy reader (mfoc-style "
                     "default-key check), then read whatever sectors a key worked on.",
        epilog="Example:\n  %(prog)s\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--dev", default="/dev/hidraw1", help="HID device path (default /dev/hidraw1)")
    args = ap.parse_args()

    r = Reader(args.dev)
    try:
        if not sync_and_handshake(r):
            sys.exit("FAILED: could not sync with device (is it freshly plugged in?)")
        do_keycheck(r)
    finally:
        r.close()


def do_keycheck(r):
    """Try KNOWN_KEYS on every sector, print results, then read whatever
    sectors authenticated. Returns {sector: (key_hex, "A"|"B")}."""
    print("Looking for a card...")
    uid = r.list_passive_target()
    if uid is None:
        print("No card detected.")
        return {}
    print(f"UID: {uid.hex().upper()}\n")

    found = {}
    for sector in range(16):
        first_block = sector * 4
        hit = None
        for key_hex in KNOWN_KEYS:
            key = bytes.fromhex(key_hex)
            if r.mifare_auth(first_block, uid, key, key_type=0x60):
                hit = (key_hex, "A")
                break
            if r.mifare_auth(first_block, uid, key, key_type=0x61):
                hit = (key_hex, "B")
                break
        status = f"key {hit[0]} (type {hit[1]})" if hit else "NO known key worked"
        print(f"sector {sector:2d}: {status}")
        if hit:
            found[sector] = hit

    print(f"\n{len(found)}/16 sectors authenticated with a known key.")

    if found:
        print("\nReading authenticated sectors:")
        for sector, (key_hex, ktype) in found.items():
            key = bytes.fromhex(key_hex)
            key_type = 0x60 if ktype == "A" else 0x61
            first_block = sector * 4
            if not r.mifare_auth(first_block, uid, key, key_type):
                print(f"sector {sector:2d}: re-auth failed, skipping")
                continue
            for b in range(first_block, first_block + 4):
                data = r.mifare_read(b)
                if data is not None:
                    print(f"  sector {sector:2d} block {b:3d}: {data.hex()}")
    return found


if __name__ == "__main__":
    main()

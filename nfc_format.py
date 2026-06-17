#!/usr/bin/env python3
"""Format the card on the reader back to Mifare Classic factory defaults:
data blocks zeroed, sector trailers reset to KeyA=KeyB=FFFFFFFFFFFF with
the standard NXP default access bits (FF 07 80) + GPB byte (0x69).

Block 0 (UID/manufacturer block) is never touched.
"""
import sys
import argparse

from nfc_read import Reader

ZERO_BLOCK = bytes(16)
DEFAULT_ACCESS = bytes.fromhex("ff0780")
DEFAULT_GPB = 0x69


def main():
    ap = argparse.ArgumentParser(
        description="Format the card on the reader back to Mifare Classic factory defaults: "
                     "zero every data block and reset every sector trailer to "
                     "KeyA=KeyB=FFFFFFFFFFFF with standard access bits. Block 0 is never touched.",
        epilog="Examples:\n"
               "  %(prog)s                          format all 16 sectors (current key FFFFFFFFFFFF)\n"
               "  %(prog)s --key A0A1A2A3A4A5        format using a non-default current key\n"
               "  %(prog)s --sectors 1-3             format only sectors 1 to 3\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--key", default="FFFFFFFFFFFF",
                     help="current key to authenticate with before formatting (12 hex chars, "
                          "default FFFFFFFFFFFF)")
    ap.add_argument("--key-type", choices=["A", "B"], default="A",
                     help="which key slot --key refers to, A or B (default A)")
    ap.add_argument("--sectors", default="0-15",
                     help="sectors to format, e.g. '0-15' (all, default), '0-3', or '0,2,5'")
    ap.add_argument("--gpb", default=f"{DEFAULT_GPB:02x}",
                     help="GPB byte to write into the new trailer (hex, default 69)")
    ap.add_argument("--dev", default="/dev/hidraw1", help="HID device path (default /dev/hidraw1)")
    args = ap.parse_args()

    key = bytes.fromhex(args.key)
    key_type = 0x60 if args.key_type == "A" else 0x61
    gpb = bytes.fromhex(args.gpb)
    if len(gpb) != 1:
        sys.exit("--gpb must be exactly 1 byte")

    sectors = []
    for part in args.sectors.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-")
            sectors.extend(range(int(lo), int(hi) + 1))
        elif part:
            sectors.append(int(part))
    sectors = sorted(set(sectors))

    new_key = bytes.fromhex("FFFFFFFFFFFF")
    new_trailer = new_key + DEFAULT_ACCESS + gpb + new_key

    r = Reader(args.dev)
    try:
        print("Syncing with device...")
        if not r.sync():
            sys.exit("FAILED: could not sync with device (is it freshly plugged in?)")
        r.init_handshake()

        print("Looking for the target card...")
        uid = r.list_passive_target()
        if uid is None:
            sys.exit("No card detected.")
        print(f"Current UID on reader: {uid.hex().upper()}")
        print(f"New trailer template: {new_trailer.hex()}\n")

        formatted = 0
        for sector in sectors:
            first_block = sector * 4
            if not r.mifare_auth(first_block, uid, key, key_type):
                print(f"sector {sector:2d}: auth FAILED, skipping")
                continue

            ok = True
            for b in range(first_block, first_block + 3):
                if b == 0:
                    continue  # never touch the manufacturer block
                if not r.mifare_write(b, ZERO_BLOCK):
                    print(f"sector {sector:2d}: write of data block {b} FAILED")
                    ok = False

            trailer_block = first_block + 3
            if not r.mifare_write(trailer_block, new_trailer):
                print(f"sector {sector:2d}: write of trailer block {trailer_block} FAILED")
                ok = False

            print(f"sector {sector:2d}: {'formatted' if ok else 'partially formatted (see errors above)'}")
            if ok:
                formatted += 1

        print(f"\n{formatted}/{len(sectors)} sectors fully formatted.")
    finally:
        r.close()


if __name__ == "__main__":
    main()

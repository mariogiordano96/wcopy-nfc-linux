#!/usr/bin/env python3
"""Write a previously saved JSON dump (see nfc_read.py --save) onto the card
currently on the reader.

By default, block 0 (UID/manufacturer block) and sector trailers
(block % 4 == 3, which hold keys/access bits) are skipped, since writing
the wrong trailer can permanently lock a sector. Use --include-block0 /
--include-trailers to override.
"""
import sys
import argparse

from nfc_read import Reader, load_dump, sync_and_handshake


def main():
    ap = argparse.ArgumentParser(
        description="Write a previously saved JSON dump (nfc_read.py --save) back onto the "
                     "card currently on the reader.",
        epilog="Examples:\n"
               "  %(prog)s carta.json                          restore data blocks only (safe default)\n"
               "  %(prog)s carta.json --include-trailers        also restore sector trailers (keys/access bits)\n"
               "  %(prog)s carta.json --key FFFFFFFFFFFF        use a different key than the one in the dump\n"
               "\n"
               "By default block 0 and sector trailers (block %% 4 == 3) are skipped, since\n"
               "writing the wrong trailer can permanently lock a sector.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("dump", help="JSON dump file produced by nfc_read.py --save")
    ap.add_argument("--key", help="override the key stored in the dump (12 hex chars)")
    ap.add_argument("--key-type", choices=["A", "B"], help="override the key type stored in the dump")
    ap.add_argument("--include-block0", action="store_true",
                     help="also write block 0 / UID (magic/CUID cards only)")
    ap.add_argument("--include-trailers", action="store_true",
                     help="also write sector trailers (changes keys/access bits, can lock a sector if wrong)")
    ap.add_argument("--dev", default="/dev/hidraw1", help="HID device path (default /dev/hidraw1)")
    args = ap.parse_args()

    dump_uid, dump_key_hex, dump_key_type, blocks = load_dump(args.dump)
    key_hex = args.key or dump_key_hex
    key_type_letter = args.key_type or dump_key_type

    r = Reader(args.dev)
    try:
        if not sync_and_handshake(r):
            sys.exit("FAILED: could not sync with device (is it freshly plugged in?)")
        do_write_dump(r, blocks, key_hex, key_type_letter, args.include_block0, args.include_trailers)
    finally:
        r.close()


def do_write_dump(r, blocks, key_hex, key_type_letter, include_block0=False, include_trailers=False):
    key = bytes.fromhex(key_hex)
    key_type = 0x60 if key_type_letter == "A" else 0x61

    print(f"Dump: key={key_hex} type={key_type_letter} blocks={len(blocks)}")

    to_write = {}
    skipped = []
    for b, data in blocks.items():
        if b == 0 and not include_block0:
            skipped.append(b)
            continue
        if b % 4 == 3 and not include_trailers:
            skipped.append(b)
            continue
        to_write[b] = data
    if skipped:
        print(f"Skipping {len(skipped)} block(s) by default (block 0 / trailers): {skipped}")

    print("Looking for the target card...")
    uid = r.list_passive_target()
    if uid is None:
        print("No card detected.")
        return 0

    print(f"Current UID on reader: {uid.hex().upper()}")

    written = 0
    for sector in sorted({b // 4 for b in to_write}):
        first_block = sector * 4
        if not r.mifare_auth(first_block, uid, key, key_type):
            print(f"sector {sector:2d}: auth FAILED, skipping its blocks")
            continue
        for b in range(first_block, first_block + 4):
            if b not in to_write:
                continue
            data = bytes.fromhex(to_write[b]) if isinstance(to_write[b], str) else to_write[b]
            ok = r.mifare_write(b, data)
            print(f"  block {b:3d}: {'OK' if ok else 'WRITE FAILED'}")
            if ok:
                written += 1

    print(f"\nWrote {written}/{len(to_write)} blocks.")
    return written


if __name__ == "__main__":
    main()

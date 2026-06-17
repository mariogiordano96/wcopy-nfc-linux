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

from nfc_read import Reader, load_dump


def main():
    ap = argparse.ArgumentParser(description="Write a saved dump onto the card on the reader")
    ap.add_argument("dump", help="JSON dump file produced by nfc_read.py --save")
    ap.add_argument("--key", help="override the key stored in the dump (hex)")
    ap.add_argument("--key-type", choices=["A", "B"], help="override the key type stored in the dump")
    ap.add_argument("--include-block0", action="store_true", help="also write block 0 (magic/CUID cards only)")
    ap.add_argument("--include-trailers", action="store_true", help="also write sector trailers (risky)")
    args = ap.parse_args()

    dump_uid, dump_key_hex, dump_key_type, blocks = load_dump(args.dump)
    key_hex = args.key or dump_key_hex
    key_type_letter = args.key_type or dump_key_type
    key = bytes.fromhex(key_hex)
    key_type = 0x60 if key_type_letter == "A" else 0x61

    print(f"Dump: uid={dump_uid} key={key_hex} type={key_type_letter} blocks={len(blocks)}")

    to_write = {}
    skipped = []
    for b, data in blocks.items():
        if b == 0 and not args.include_block0:
            skipped.append(b)
            continue
        if b % 4 == 3 and not args.include_trailers:
            skipped.append(b)
            continue
        to_write[b] = data
    if skipped:
        print(f"Skipping {len(skipped)} block(s) by default (block 0 / trailers): {skipped}")

    r = Reader()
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
    finally:
        r.close()


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Write a new 4-byte UID into block 0 of the card on the wCopy reader.

Only works on "magic"/UID-changeable (Gen2/CUID-style) Mifare Classic clones,
where block 0 is writable like any other data block after authenticating
sector 0 with its key (no special unlock/backdoor sequence). Genuine NXP
Mifare Classic chips have a factory-locked, read-only block 0 and this will
simply fail (mifare_write returns False) on those.
"""
import sys
import argparse

from nfc_read import Reader

DEFAULT_KEY = b"\xff\xff\xff\xff\xff\xff"


def main():
    ap = argparse.ArgumentParser(
        description="Change the UID stored in block 0 of the card on the wCopy reader. "
                     "Only works on 'magic'/UID-changeable (Gen2/CUID-style) clone cards.",
        epilog="Example:\n"
               "  %(prog)s --uid AABBCCDD       write UID AA:BB:CC:DD onto the card on the reader\n"
               "\n"
               "Reads the current block 0 first and only replaces the UID + recomputed BCC,\n"
               "leaving SAK/ATQA/manufacturer bytes untouched. Verifies by re-reading after the write.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--uid", required=True, help="new UID, 8 hex chars (4 bytes), e.g. AABBCCDD")
    ap.add_argument("--key", default="FFFFFFFFFFFF",
                     help="current sector 0 key, 12 hex chars (default FFFFFFFFFFFF)")
    ap.add_argument("--dev", default="/dev/hidraw1", help="HID device path (default /dev/hidraw1)")
    args = ap.parse_args()

    new_uid = bytes.fromhex(args.uid)
    if len(new_uid) != 4:
        sys.exit("--uid must be exactly 4 bytes (8 hex chars)")
    key = bytes.fromhex(args.key)

    r = Reader(args.dev)
    try:
        print("Syncing with device...")
        if not r.sync():
            sys.exit("FAILED: could not sync with device (is it freshly plugged in?)")
        r.init_handshake()

        print("Looking for the target card...")
        current_uid = r.list_passive_target()
        if current_uid is None:
            sys.exit("No card detected.")
        print(f"Current UID on reader: {current_uid.hex().upper()}")

        if not r.mifare_auth(0, current_uid, key, key_type=0x60):
            sys.exit("Auth on sector 0 failed with the given key.")

        old_block0 = r.mifare_read(0)
        if old_block0 is None:
            sys.exit("Could not read current block 0.")
        print(f"Current block 0: {old_block0.hex()}")

        bcc = new_uid[0] ^ new_uid[1] ^ new_uid[2] ^ new_uid[3]
        new_block0 = new_uid + bytes([bcc]) + old_block0[5:]
        print(f"New block 0:     {new_block0.hex()}")

        if not r.mifare_auth(0, current_uid, key, key_type=0x60):
            sys.exit("Re-auth before write failed.")

        print("Writing block 0...")
        if not r.mifare_write(0, new_block0):
            sys.exit("Write FAILED. This card's block 0 is probably not writable "
                      "(genuine/locked UID, not a magic card).")
        print("Write reported success.")

        # verify: card must be re-selected (UID changed) before we can auth again
        verify_uid = r.list_passive_target()
        if verify_uid is None:
            sys.exit("Write succeeded but could not re-detect the card to verify.")
        print(f"UID after write: {verify_uid.hex().upper()}")

        if not r.mifare_auth(0, verify_uid, key, key_type=0x60):
            sys.exit("Verify auth failed after write.")
        readback = r.mifare_read(0)
        print(f"Block 0 after write: {readback.hex() if readback else 'READ FAILED'}")

        if readback == new_block0:
            print("\nSUCCESS: UID changed and verified.")
        else:
            print("\nWARNING: readback does not match what was written.")
    finally:
        r.close()


if __name__ == "__main__":
    main()

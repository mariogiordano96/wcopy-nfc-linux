#!/usr/bin/env python3
"""Single entry point for every wCopy NFC reader operation: read, key
checking, UID/dump writing, formatting, and the libnfc/mfoc bridge for
unknown-key attacks.

Run `nfctool.py <command> --help` for the options of a specific command.
"""
import os
import sys
import argparse
import subprocess

from nfc_read import Reader, sync_and_handshake, parse_sectors, save_dump, do_read
from nfc_keycheck import do_keycheck
from nfc_write_uid import do_write_uid
from nfc_write_dump import do_write_dump
from nfc_format import do_format, DEFAULT_GPB
from nfc_lf import read_lf_id

DEFAULT_DEV = "/dev/hidraw1"


def cmd_read(args):
    r = Reader(args.dev)
    try:
        if not sync_and_handshake(r):
            sys.exit("FAILED: could not sync with device (is it freshly plugged in?)")
        sectors = parse_sectors(args.sectors)
        do_read(r, args.key, args.key_type, sectors, args.save)
    finally:
        r.close()


def cmd_keycheck(args):
    r = Reader(args.dev)
    try:
        if not sync_and_handshake(r):
            sys.exit("FAILED: could not sync with device (is it freshly plugged in?)")
        do_keycheck(r)
    finally:
        r.close()


def cmd_write_uid(args):
    new_uid = bytes.fromhex(args.uid)
    if len(new_uid) != 4:
        sys.exit("--uid must be exactly 4 bytes (8 hex chars)")
    r = Reader(args.dev)
    try:
        if not sync_and_handshake(r):
            sys.exit("FAILED: could not sync with device (is it freshly plugged in?)")
        do_write_uid(r, new_uid, args.key)
    finally:
        r.close()


def cmd_write_dump(args):
    import json
    with open(args.dump) as f:
        data = json.load(f)
    blocks = {int(b): bytes.fromhex(h) for b, h in data["blocks"].items()}
    key_hex = args.key or data["key"]
    key_type_letter = args.key_type or data["key_type"]

    r = Reader(args.dev)
    try:
        if not sync_and_handshake(r):
            sys.exit("FAILED: could not sync with device (is it freshly plugged in?)")
        do_write_dump(r, blocks, key_hex, key_type_letter, args.include_block0, args.include_trailers)
    finally:
        r.close()


def cmd_format(args):
    gpb = bytes.fromhex(args.gpb)
    if len(gpb) != 1:
        sys.exit("--gpb must be exactly 1 byte")
    sectors = parse_sectors(args.sectors)
    r = Reader(args.dev)
    try:
        if not sync_and_handshake(r):
            sys.exit("FAILED: could not sync with device (is it freshly plugged in?)")
        do_format(r, args.key, args.key_type, sectors, gpb)
    finally:
        r.close()


def cmd_mfoc(args):
    command = args.libnfc_command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        sys.exit("Specify the libnfc command to run, e.g.: nfctool.py mfoc -- mfoc -O dump.mfd")
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "run_with_libnfc.sh")
    rc = subprocess.call([script] + command)
    sys.exit(rc)


def cmd_read_id(args):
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
        print(f"125 kHz ID: {card_id.hex().upper()}")
        print(f"Decimal:    {int.from_bytes(card_id, 'big'):010d}")
    finally:
        r.close()


def cmd_gui(args):
    try:
        import nfc_gui
    except ImportError as e:
        sys.exit(f"GUI dependencies not available ({e}). Install with: "
                 f"sudo apt install python3-gi gir1.2-gtk-3.0")
    nfc_gui.main()


def build_parser():
    ap = argparse.ArgumentParser(
        prog="nfctool.py",
        description="Single entry point for the wCopy NFC reader: read, write, format Mifare "
                     "Classic cards, and run libnfc/mfoc for unknown-key attacks.",
        epilog="Examples:\n"
               "  %(prog)s read                              read all sectors with the default key\n"
               "  %(prog)s read --save card.json             read and save a JSON dump\n"
               "  %(prog)s keycheck                           try known default keys per sector\n"
               "  %(prog)s write-uid --uid AABBCCDD           change the UID (magic cards only)\n"
               "  %(prog)s write-dump card.json               restore a saved dump\n"
               "  %(prog)s format                             reset data+trailers to factory defaults\n"
               "  %(prog)s mfoc -- mfoc -O dump.mfd            run mfoc through the libnfc bridge\n"
               "  %(prog)s mfoc -- nfc-list                    run any libnfc tool the same way\n"
               "  %(prog)s gui                                 launch the graphical interface\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = ap.add_subparsers(dest="command", required=True)

    p = sub.add_parser("read", help="read a card and print/save every block",
                        description="Detect the card UID, authenticate each sector with a key, "
                                    "print every block, and optionally save a JSON dump.")
    p.add_argument("--dev", default=DEFAULT_DEV, help="HID device path (default %(default)s)")
    p.add_argument("--key", default="FFFFFFFFFFFF",
                    help="12 hex chars (6 bytes) key, same for every sector (default FFFFFFFFFFFF)")
    p.add_argument("--key-type", choices=["A", "B"], default="A", help="key slot to use (default A)")
    p.add_argument("--sectors", default="0-15", help="e.g. '0-15' (default, all), '0-3', or '0,2,5'")
    p.add_argument("--save", metavar="FILE.json", help="also save UID/key/blocks to this JSON file")
    p.set_defaults(func=cmd_read)

    p = sub.add_parser("read-id", help="read a 125 kHz EM4100/T5577 ID card",
                        description="Poll the 125 kHz field and print the 5-byte ID of an "
                                    "EM4100/T5577 card (read-only).")
    p.add_argument("--dev", default=DEFAULT_DEV, help="HID device path (default %(default)s)")
    p.set_defaults(func=cmd_read_id)

    p = sub.add_parser("keycheck", help="try known default keys on every sector",
                        description="Try a dictionary of well-known public Mifare Classic default "
                                    "keys against every sector (mfoc-style), then read whatever "
                                    "sectors a key worked on.")
    p.add_argument("--dev", default=DEFAULT_DEV, help="HID device path (default %(default)s)")
    p.set_defaults(func=cmd_keycheck)

    p = sub.add_parser("write-uid", help="change the UID in block 0 (magic cards only)",
                        description="Change the UID stored in block 0. Only works on "
                                    "'magic'/UID-changeable (Gen2/CUID-style) clone cards.")
    p.add_argument("--dev", default=DEFAULT_DEV, help="HID device path (default %(default)s)")
    p.add_argument("--uid", required=True, help="new UID, 8 hex chars (4 bytes), e.g. AABBCCDD")
    p.add_argument("--key", default="FFFFFFFFFFFF", help="current sector 0 key (default FFFFFFFFFFFF)")
    p.set_defaults(func=cmd_write_uid)

    p = sub.add_parser("write-dump", help="restore a saved JSON dump onto a card",
                        description="Write a previously saved JSON dump ('read --save') back onto "
                                    "the card on the reader. Block 0 and sector trailers are "
                                    "skipped by default since writing the wrong trailer can "
                                    "permanently lock a sector.")
    p.add_argument("--dev", default=DEFAULT_DEV, help="HID device path (default %(default)s)")
    p.add_argument("dump", help="JSON dump file produced by 'read --save'")
    p.add_argument("--key", help="override the key stored in the dump (12 hex chars)")
    p.add_argument("--key-type", choices=["A", "B"], help="override the key type stored in the dump")
    p.add_argument("--include-block0", action="store_true", help="also write block 0/UID (magic cards only)")
    p.add_argument("--include-trailers", action="store_true", help="also write sector trailers (risky)")
    p.set_defaults(func=cmd_write_dump)

    p = sub.add_parser("format", help="reset data blocks and trailers to factory defaults",
                        description="Zero every data block and reset every sector trailer to "
                                    "KeyA=KeyB=FFFFFFFFFFFF with standard access bits. Block 0 "
                                    "(UID) is never touched.")
    p.add_argument("--dev", default=DEFAULT_DEV, help="HID device path (default %(default)s)")
    p.add_argument("--key", default="FFFFFFFFFFFF", help="current key to authenticate with (default FFFFFFFFFFFF)")
    p.add_argument("--key-type", choices=["A", "B"], default="A", help="key slot --key refers to (default A)")
    p.add_argument("--sectors", default="0-15", help="e.g. '0-15' (default, all), '0-3', or '0,2,5'")
    p.add_argument("--gpb", default=f"{DEFAULT_GPB:02x}", help="GPB byte for the new trailer (default 69)")
    p.set_defaults(func=cmd_format)

    p = sub.add_parser("mfoc", help="run mfoc/nfc-list/mfcuk through the libnfc bridge",
                        description="Set up the PN532-over-UART bridge and run any libnfc-based "
                                    "tool against the wCopy reader (for unknown-key DarkSide/nested "
                                    "attacks via mfoc/mfcuk, or plain nfc-list).")
    p.add_argument("libnfc_command", nargs=argparse.REMAINDER,
                    help="command to run, e.g. -- mfoc -O dump.mfd")
    p.set_defaults(func=cmd_mfoc)

    p = sub.add_parser("gui", help="launch the GTK3 graphical interface",
                        description="Launch the GTK3 GUI (read/keycheck/write-uid/write-dump/"
                                    "format/mfoc), a graphical front-end for the same operations "
                                    "as the other subcommands. Requires python3-gi + gir1.2-gtk-3.0.")
    p.set_defaults(func=cmd_gui)

    return ap


def main():
    args = build_parser().parse_args()
    args.func(args)


if __name__ == "__main__":
    main()

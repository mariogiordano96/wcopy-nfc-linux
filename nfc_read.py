#!/usr/bin/env python3
"""Generic Mifare Classic reader for the wCopy Smart Reader (0416:b030) via /dev/hidraw1.

Protocol reverse-engineered from a Windows USBPcap capture + nfcPro_wbw.exe
disassembly (see NOTES.md). No dependency on any specific capture file:
every command is built from scratch.
"""
import os
import select
import sys
import argparse

DEV = "/dev/hidraw1"
BOOT_SEQ = 0x0c12  # observed device-internal seq counter value right after power-on


def checksum(payload):
    return (~sum(payload)) & 0xff


class ReaderError(Exception):
    pass


class Reader:
    def __init__(self, dev=DEV):
        self.fd = os.open(dev, os.O_RDWR)
        self.seq = None

    def close(self):
        os.close(self.fd)

    def _build(self, seq, content):
        length = 4 + len(content) + 2
        header = bytes([0x01, length & 0xff, seq & 0xff, (seq >> 8) & 0xff])
        payload = header + content
        chk = checksum(payload)
        frame = payload + bytes([chk, 0xfe])
        return frame.ljust(64, b"\x00")

    def _try(self, seq, content, timeout):
        pkt = self._build(seq, content)
        os.write(self.fd, pkt)
        r, _, _ = select.select([self.fd], [], [], timeout)
        return os.read(self.fd, 64) if r else None

    def _send(self, content, timeout=1.0):
        if self.seq is None:
            raise ReaderError("not synced; call sync() first")
        resp = self._try(self.seq, content, timeout)
        if resp is None:
            return None
        self.seq += 2  # one slot for our OUT, one for the device's IN
        return resp

    def sync(self, center=BOOT_SEQ, radius=200, timeout=0.08):
        """Find the device's current expected seq by probing around a known-good
        starting value (works right after a fresh power-on/replug)."""
        probe = bytes([0xff, 0x00, 0x68])  # harmless "get firmware version" query
        for delta in range(0, radius + 1):
            for seq in ({center + delta, center - delta} if delta else {center}):
                if seq < 0:
                    continue
                resp = self._try(seq, probe, timeout)
                if resp is not None:
                    self.seq = seq + 2
                    return True
        return False

    def _pn532(self, tfi_pd, timeout=1.0):
        content = bytes([0xff, 0x00, 0x00, 0x00, len(tfi_pd)]) + tfi_pd
        resp = self._send(content, timeout=timeout)
        if resp is None:
            return None
        length = resp[1]
        return resp[4:length - 2]  # PN532 payload: starts with TFI=0xd5, CMD, ...

    def init_handshake(self):
        """Device init/query sequence observed in the capture (content-only,
        no literal capture bytes needed)."""
        self._send(bytes([0xff, 0x00, 0x68]))  # get firmware version string
        self._send(bytes([0xff, 0x00, 0x69]))  # get serial number string
        self._send(bytes([0xff, 0x00, 0x62, 0x01, 0x06, 0x00, 0x00, 0x1f, 0x01, 0xfa, 0x00]))
        self._send(bytes([0xff, 0x00, 0x40, 0x50, 0x04, 0x05, 0x01, 0x01, 0x01]))

    def list_passive_target(self, timeout=1.0):
        resp = self._pn532(bytes([0xd4, 0x4a, 0x01, 0x00]), timeout=timeout)
        if resp is None or len(resp) < 8 or resp[0] != 0xd5 or resp[1] != 0x4b:
            return None
        nb_tg = resp[2]
        if nb_tg == 0:
            return None
        uid_len = resp[7]
        return bytes(resp[8:8 + uid_len])

    def mifare_auth(self, block, uid, key=b"\xff\xff\xff\xff\xff\xff", key_type=0x60):
        tfi_pd = bytes([0xd4, 0x40, 0x01, key_type, block]) + key + uid
        resp = self._pn532(tfi_pd)
        if resp is None or len(resp) < 3 or resp[0] != 0xd5:
            return False
        return resp[2] == 0x00

    def mifare_read(self, block):
        tfi_pd = bytes([0xd4, 0x40, 0x01, 0x30, block])
        resp = self._pn532(tfi_pd)
        if resp is None or len(resp) < 19 or resp[0] != 0xd5 or resp[2] != 0x00:
            return None
        return bytes(resp[3:19])

    def mifare_write(self, block, data16):
        if len(data16) != 16:
            raise ValueError("block data must be exactly 16 bytes")
        tfi_pd = bytes([0xd4, 0x40, 0x01, 0xa0, block]) + bytes(data16)
        resp = self._pn532(tfi_pd)
        if resp is None or len(resp) < 3 or resp[0] != 0xd5:
            return False
        return resp[2] == 0x00

    def read_card(self, key=b"\xff\xff\xff\xff\xff\xff", sectors=range(16), key_type=0x60):
        uid = self.list_passive_target()
        if uid is None:
            return None, {}
        blocks = {}
        for sector in sectors:
            first_block = sector * 4
            if not self.mifare_auth(first_block, uid, key, key_type):
                continue
            for b in range(first_block, first_block + 4):
                data = self.mifare_read(b)
                if data is not None:
                    blocks[b] = data
        return uid, blocks


def parse_sectors(spec):
    sectors = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-")
            sectors.update(range(int(lo), int(hi) + 1))
        elif part:
            sectors.add(int(part))
    return sorted(sectors)


def save_dump(path, uid, key_hex, key_type_letter, blocks):
    import json
    data = {
        "uid": uid.hex().upper(),
        "key": key_hex.upper(),
        "key_type": key_type_letter,
        "blocks": {str(b): blocks[b].hex() for b in sorted(blocks)},
    }
    with open(path, "w") as f:
        json.dump(data, f, indent=2)


def load_dump(path):
    import json
    with open(path) as f:
        data = json.load(f)
    blocks = {int(b): bytes.fromhex(h) for b, h in data["blocks"].items()}
    return data["uid"], data["key"], data["key_type"], blocks


def main():
    ap = argparse.ArgumentParser(
        description="Read a Mifare Classic card on the wCopy NFC reader: detect the UID, "
                     "authenticate each sector with a key, and print every block.",
        epilog="Examples:\n"
               "  %(prog)s                              read all 16 sectors with the default key\n"
               "  %(prog)s --sectors 0-3                 read only the first 4 sectors\n"
               "  %(prog)s --key A0A1A2A3A4A5 --key-type B   use a non-default Key B\n"
               "  %(prog)s --save carta.json             also save UID/key/blocks to a JSON dump\n"
               "\n"
               "See also: nfc_keycheck.py (try several known default keys per sector),\n"
               "nfc_write_dump.py (write a saved dump back onto a card).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--dev", default=DEV, help=f"HID device path (default {DEV})")
    ap.add_argument("--key", default="FFFFFFFFFFFF",
                     help="12 hex chars (6 bytes) authentication key, same for every sector "
                          "requested (default FFFFFFFFFFFF, the Mifare factory default)")
    ap.add_argument("--key-type", choices=["A", "B"], default="A",
                     help="which key slot to authenticate with, A or B (default A)")
    ap.add_argument("--sectors", default="0-15",
                     help="sectors to read, e.g. '0-15' (all, default), '0-3', or '0,2,5'")
    ap.add_argument("--save", metavar="FILE.json",
                     help="also write the UID, key and every block read into this JSON file, "
                          "for later use with nfc_write_dump.py")
    args = ap.parse_args()

    key = bytes.fromhex(args.key)
    if len(key) != 6:
        sys.exit("key must be exactly 6 bytes (12 hex chars)")
    sectors = parse_sectors(args.sectors)

    r = Reader(args.dev)
    try:
        if not sync_and_handshake(r):
            sys.exit("FAILED: could not sync with device (is it freshly plugged in?)")
        do_read(r, args.key, args.key_type, sectors, args.save)
    finally:
        r.close()


def sync_and_handshake(r):
    print("Syncing with device...")
    if not r.sync():
        return False
    print(f"Synced (seq=0x{r.seq:04x}). Running init handshake...")
    r.init_handshake()
    return True


def do_read(r, key_hex, key_type_letter, sectors, save_path=None):
    """Read `sectors` with `key_hex`/`key_type_letter`, print every block, and
    optionally save a JSON dump. Returns (uid, blocks) or (None, {}) if no card."""
    key = bytes.fromhex(key_hex)
    key_type = 0x60 if key_type_letter == "A" else 0x61

    print("Looking for a card...")
    uid, blocks = r.read_card(key=key, sectors=sectors, key_type=key_type)
    if uid is None:
        print("No card detected.")
        return None, {}
    print(f"UID: {uid.hex().upper()}\n")
    for b in sorted(blocks):
        sector = b // 4
        print(f"sector {sector:2d} block {b:3d}: {blocks[b].hex()}")
    total_blocks = sum(4 for _ in sectors)
    print(f"\nRead {len(blocks)}/{total_blocks} blocks "
          f"({len(blocks)//4 if blocks else 0} sectors authenticated with key {key_hex}).")

    if save_path:
        save_dump(save_path, uid, key_hex, key_type_letter, blocks)
        print(f"\nDump saved to {save_path}")
    return uid, blocks


if __name__ == "__main__":
    main()

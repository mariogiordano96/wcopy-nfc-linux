#!/usr/bin/env python3
import os, select

DEV = "/dev/hidraw1"
DUMP = "/tmp/hid_dump_full.tsv"

def checksum(payload):
    return (~sum(payload)) & 0xff

def build_frame(direction, seq, content):
    length = 4 + len(content) + 2  # header(4) + content + chk(1) + eom(1)
    header = bytes([direction, length & 0xff, seq & 0xff, (seq >> 8) & 0xff])
    payload = header + content
    chk = checksum(payload)
    eom = 0xfe if direction == 0x01 else 0xfd
    frame = payload + bytes([chk, eom])
    return frame.ljust(64, b"\x00")

def send_recv(fd, pkt, timeout=1.0):
    os.write(fd, pkt)
    r, _, _ = select.select([fd], [], [], timeout)
    return os.read(fd, 64) if r else None

def load_pairs():
    rows = []
    with open(DUMP) as f:
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 4:
                continue
            frame, t, ep, data = parts
            rows.append((int(frame), float(t), ep, bytes.fromhex(data)))
    pairs = []
    i = 0
    while i < len(rows) - 1:
        if rows[i][2] == "0x02" and rows[i+1][2] == "0x81":
            pairs.append((rows[i], rows[i+1]))
            i += 2
        else:
            i += 1
    return pairs

def main():
    pairs = load_pairs()
    target_idx = next(i for i, p in enumerate(pairs) if p[0][0] == 265)

    fd = os.open(DEV, os.O_RDWR)
    try:
        # 1. faithful replay of the handshake (pairs before InListPassiveTarget)
        last_in_seq = None
        for (out_frame, _, _, out_data), (in_frame, _, _, expected_in) in pairs[:target_idx]:
            actual = send_recv(fd, out_data, timeout=1.0)
            if actual != expected_in:
                print(f"WARNING: setup pair OUT f{out_frame} mismatch, aborting")
                return
            last_in_seq = actual[2] | (actual[3] << 8)
        print(f"Handshake replay OK ({target_idx} pairs). last_in_seq=0x{last_in_seq:04x}")

        # 2. build a brand-new InListPassiveTarget command ourselves (not copied bytes)
        next_seq = last_in_seq + 1
        content = bytes([0xff, 0x00, 0x00, 0x00, 0x04, 0xd4, 0x4a, 0x01, 0x00])
        pkt = build_frame(0x01, next_seq, content)
        print(f"\nFreshly built packet (seq=0x{next_seq:04x}): {pkt.hex()}")

        resp = send_recv(fd, pkt, timeout=1.0)
        print("Response:", resp.hex() if resp else "TIMEOUT")

        if resp:
            in_seq = resp[2] | (resp[3] << 8)
            in_chk_ok = checksum(resp[:resp[1]-2]) == resp[resp[1]-2]
            print(f"  resp seq=0x{in_seq:04x}  own-checksum-valid={in_chk_ok}")
            # try to extract UID if InListPassiveTarget-style response
            payload = resp[4:resp[1]-2]
            print("  PN532 payload:", payload.hex())
    finally:
        os.close(fd)

if __name__ == "__main__":
    main()

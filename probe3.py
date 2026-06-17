#!/usr/bin/env python3
import os, select, sys

DEV = "/dev/hidraw1"
DUMP = "/tmp/hid_dump_full.tsv"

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

def send_recv(fd, pkt, timeout=2.0):
    os.write(fd, pkt)
    r, _, _ = select.select([fd], [], [], timeout)
    return os.read(fd, 64) if r else None

def main():
    pairs = load_pairs()
    # find index of pair whose OUT frame number == 265
    target_idx = next(i for i, p in enumerate(pairs) if p[0][0] == 265)
    print(f"target pair index = {target_idx}")

    fd = os.open(DEV, os.O_RDWR)
    try:
        # 1. faithfully replay everything up to (not including) target_idx
        for (out_frame, _, _, out_data), (in_frame, _, _, expected_in) in pairs[:target_idx]:
            os.write(fd, out_data)
            r, _, _ = select.select([fd], [], [], 1.0)
            actual = os.read(fd, 64) if r else None
            if actual != expected_in:
                print(f"WARNING: setup pair OUT f{out_frame} mismatch, aborting")
                print(" expected:", expected_in.hex())
                print(" actual  :", (actual.hex() if actual else "TIMEOUT"))
                return
        print(f"Setup replay of {target_idx} pairs OK, matched expected responses.")

        # 2. take target pair, corrupt checksum, keep seq/content identical
        (out_frame, _, _, out_data), (in_frame, _, _, expected_in) = pairs[target_idx]
        bad = bytearray(out_data)
        length = bad[1]
        chk_index = length - 2  # position of checksum byte within the valid frame
        original_chk = bad[chk_index]
        bad[chk_index] = original_chk ^ 0xFF  # corrupt it
        bad_pkt = bytes(bad)

        print(f"\nOriginal OUT (correct chk=0x{original_chk:02x}):", out_data.hex())
        print(f"Corrupted OUT (chk=0x{bad[chk_index]:02x})      :", bad_pkt.hex())

        resp = send_recv(fd, bad_pkt)
        print("\nExpected IN (from capture):", expected_in.hex())
        print("Actual IN (corrupted chk) :", resp.hex() if resp else "TIMEOUT/NO RESPONSE")

        if resp == expected_in:
            print("\n=> RESULT: device responded CORRECTLY despite wrong checksum -> checksum NOT validated by device")
        elif resp is None:
            print("\n=> RESULT: NO response at all -> checksum (or something tied to it) IS validated/required")
        else:
            print("\n=> RESULT: device responded but DIFFERENTLY -> inconclusive/interesting")
    finally:
        os.close(fd)

if __name__ == "__main__":
    main()

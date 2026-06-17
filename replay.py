#!/usr/bin/env python3
import os, sys, select, time

DEV = "/dev/hidraw1"
DUMP = "/tmp/hid_dump_full.tsv"

def load_rows():
    rows = []
    with open(DUMP) as f:
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 4:
                continue
            frame, t, ep, data = parts
            rows.append((int(frame), float(t), ep, bytes.fromhex(data)))
    return rows

def main():
    start = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 10
    timeout = float(sys.argv[3]) if len(sys.argv) > 3 else 2.0

    rows = load_rows()
    # build OUT/IN pairs in order
    pairs = []
    i = 0
    while i < len(rows) - 1:
        if rows[i][2] == "0x02" and rows[i+1][2] == "0x81":
            pairs.append((rows[i], rows[i+1]))
            i += 2
        else:
            i += 1

    print(f"Total OUT/IN pairs in capture: {len(pairs)}")
    sel = pairs[start:start+count]

    ok = 0
    mismatches = []
    fd = os.open(DEV, os.O_RDWR)
    try:
        for idx, ((out_frame, out_t, _, out_data), (in_frame, in_t, _, expected_in)) in enumerate(sel):
            n = os.write(fd, out_data)
            r, _, _ = select.select([fd], [], [], timeout)
            actual_in = os.read(fd, 64) if r else None
            match = (actual_in == expected_in)
            if match:
                ok += 1
            else:
                mismatches.append((idx, out_frame, in_frame, out_data, expected_in, actual_in))
    finally:
        os.close(fd)

    print(f"Matched: {ok}/{len(sel)}")
    for idx, out_frame, in_frame, out_data, expected_in, actual_in in mismatches:
        print(f"MISMATCH pair#{start+idx} OUT f{out_frame} IN f{in_frame}")
        print(f"  sent     : {out_data.hex()}")
        print(f"  expected : {expected_in.hex()}")
        print(f"  actual   : {actual_in.hex() if actual_in else 'TIMEOUT/None'}")

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
import os, select

DEV = "/dev/hidraw1"

def checksum(payload):
    return (~sum(payload)) & 0xff

def build_frame(direction, seq, content):
    header = bytes([direction, 0, seq & 0xff, (seq >> 8) & 0xff])
    payload = header + content
    chk = checksum(payload)
    eom = 0xfe if direction == 0x01 else 0xfd
    frame = payload + bytes([chk, eom])
    length = len(frame)
    frame = bytes([frame[0], length]) + frame[2:]
    return frame.ljust(64, b"\x00")

def send_recv(fd, seq, content, timeout=0.3):
    pkt = build_frame(0x01, seq, content)
    os.write(fd, pkt)
    r, _, _ = select.select([fd], [], [], timeout)
    return os.read(fd, 64) if r else None

def resync_seq(fd, start=0, span=4000):
    """Find the device's expected next seq by linear probing with a harmless
    no-op-ish content (here: the firmware-version-style poll '68 xx' minimal probe)."""
    probe_content = bytes.fromhex("ff00000004d44a0100")  # InListPassiveTarget MaxTg=1 BrTy=0
    for seq in range(start, start + span):
        resp = send_recv(fd, seq, probe_content, timeout=0.15)
        if resp is not None:
            return seq, resp
    return None, None

def main():
    fd = os.open(DEV, os.O_RDWR)
    try:
        print("Resyncing sequence counter...")
        seq, resp = resync_seq(fd, start=3170, span=300)
        if seq is None:
            print("FAILED to resync (no response found in scanned range)")
            return
        print(f"Resynced at seq=0x{seq:04x}, resp={resp.hex()}")

        next_seq = seq + 1
        content = bytes.fromhex("ff00000004d44a0100")  # InListPassiveTarget MaxTg=1 BrTy=0
        resp = send_recv(fd, next_seq, content, timeout=1.0)
        print(f"InListPassiveTarget @ seq=0x{next_seq:04x}")
        print("response:", resp.hex() if resp else "TIMEOUT")
    finally:
        os.close(fd)

if __name__ == "__main__":
    main()

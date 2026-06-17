#!/usr/bin/env python3
import os, select

DEV = "/dev/hidraw1"

def build_out(seq, content, chk):
    body = bytes([0x01, 0, seq & 0xff, (seq >> 8) & 0xff]) + content + bytes([chk, 0xfe])
    length = len(body)
    body = bytes([body[0], length]) + body[2:]
    return body.ljust(64, b"\x00")

def send_recv(fd, pkt, timeout=2.0):
    os.write(fd, pkt)
    r, _, _ = select.select([fd], [], [], timeout)
    return os.read(fd, 64) if r else None

fd = os.open(DEV, os.O_RDWR)
try:
    # InListPassiveTarget: d4 4a 01 00, original chk was 0x4f at seq 0x72
    # Try with bogus seq and bogus checksum (0x00) to see if device validates them
    content = bytes.fromhex("ff00000004d44a0100")
    pkt = build_out(seq=0x0001, content=content, chk=0x00)
    print("sent:", pkt.hex())
    resp = send_recv(fd, pkt)
    print("resp:", resp.hex() if resp else "TIMEOUT")
finally:
    os.close(fd)

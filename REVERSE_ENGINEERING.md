# How we decoded the protocol — step by step

This document tells, in chronological order, **how** the reverse engineering of the "wCopy Smart
Reader" USB device was done, from the first `lsusb` to the fully decoded protocol verified on
real hardware. `NOTES.md` remains the dry technical reference (bytes, offsets, formulas); this
file is the "behind the scenes" — useful if you want to redo similar work on another device, or
just want to understand why certain choices were made.

No commercial or private tool was used to crack anything: all the work was done with standard
analysis tools (Wireshark/USBPcap, radare2, Python) on a device owned by the author, for the
purpose of making it work on Linux.

## 1. The starting problem

A cheap USB NFC/RFID reader, sold under various Chinese names (NSCCN "wCopy Smart Reader",
nfccopy.com, etc. — all reselling the same OEM hardware), identified by `lsusb` as:

```
ID 0416:b030 Winbond Electronics Corp.
```

The official software (`nfcPro.exe`, branded "WBW NFC" / "Super RFID Copier") only exists for
Windows. Goal: use the reader directly from Linux (Kali), without the original software.

## 2. Understanding the device at the USB level

Plugging in the reader, `lsusb -v` shows a **composite device** with two interfaces:

- **Interface 0 — HID**: Interrupt IN `0x81` / OUT `0x02`, 64-byte reports, no Report ID.
  Binds to the generic `hid-generic` kernel driver and exposes `/dev/hidraw1`.
- **Interface 1 — Mass Storage**: mounts like a USB stick, contains only a `.url` file pointing
  to the Windows software download. Useless for our purposes.

Reading the **HID report descriptor** via `ioctl(HIDIOCGRDESC)`:

```
05 01 09 00 a1 01 15 00 25 ff 19 01 29 08 95 40 75 08 81 02 19 01 29 08 91 02 c0
```

Decoded: Generic Desktop Page, Usage `0x00` (Undefined), 64-byte Input report, 64-byte Output
report, **no Report ID, no Feature Report**. A "generic" descriptor from a cheap template
(typical of many Chinese USB-HID boards, e.g. the Microchip Generic HID templates) — it gives no
information about the actual application protocol, only about the shape of the packets.

## 3. First attempt: run the original software under Wine

Before reverse-engineering from scratch, it makes sense to try the lazier route: run the Windows
executable on Linux via Wine. It didn't work, and it was useful to understand **why**:

- The binary uses the open-source **hidapi** library (`hid_open`, `hid_read`,
  `hid_get_feature_report`...), confirmed with `strings` on the exe.
- `winebus` (the Wine layer that forwards real HID devices to Windows apps) **never enumerates**
  the device (VID/PID `0416:b030`) among the HID devices, even with correct permissions on
  `/dev/hidraw1` (verified with `WINEDEBUG=+hid,+setupapi,+winebus`).
- Most likely hypothesis: the Linux kernel interprets the report descriptor (Generic Desktop
  Page, generic axes) as a potentially "joystick-like" device and also creates an evdev node
  (`/proc/bus/input/devices` shows `EV=9`, `ABS` bit set). Wine seems to exclude these devices
  from standard HID enumeration to avoid duplicates with its own SDL/joystick backend.
- Practical result: the Windows program under Wine **always crashes at the same address**
  (`0041393D`, a read page fault at offset +8 — a typical null pointer/vtable dereference),
  consistent with an empty HID reader list: the app looks for a device that, to it, doesn't
  exist.

Conclusion: no Wine. The protocol has to be spoken natively from Linux.

## 4. Second attempt: blindly adapting a known protocol

Before moving to a real USB capture, a quicker approach was tried: the open-source project
[`charlysan/pyrfidhid`](https://github.com/charlysan/pyrfidhid) implements a protocol for
*similar* Chinese HID RFID readers (default VID/PID `ffff:0035`). The idea was to adapt its
framing (SOM/EOM/XOR-CRC) to our device.

**Didn't work**: that library uses **Feature Report**, which our report descriptor doesn't
define at all (as seen above: zero mentions of Feature Report). Test frames (beep, read)
adapted to 64-byte Input/Output Reports produced no response and no physical reaction (no beep
from the device) — no observable signal to iterate on, so this path was abandoned. Lesson:
without a reference point (even a single bit changing in response to an input), "trial and
error" reverse engineering of a binary protocol has no way to converge.

## 5. Capturing real traffic

The only solid path: watch the official software talk to the device **for real**, on an actual
Windows machine (a VM with USB passthrough), with Wireshark + **USBPcap** during a read operation
with an NFC card physically on the reader.

On the Linux side, in preparation (and reused later to analyze local USB traffic too):

- `usbmon` kernel module loaded (`sudo modprobe usbmon`);
- permissions on `/dev/usbmon*` granted to the `wireshark` group;
- a persistent udev rule for access to `/dev/hidraw*` on the device's VID:PID, so as not to need
  root for later tests.

Result: `pcap.lettura.ebip.pcapng`, a USBPcap capture from Windows 10 of a successful read of an
EBIP card (Mifare Classic, UID `45:3E:39:51`) with the official app — **2802 packets** of 64-byte
HID Interrupt traffic on endpoints `0x02` (OUT) / `0x81` (IN). This file is included in the repo
([`pcap.lettura.ebip.pcapng`](pcap.lettura.ebip.pcapng)) exactly as used for the analysis.

## 6. Finding the packet structure

Opening the capture in Wireshark and comparing dozens of OUT/IN packets by eye, the common
structure emerges fairly quickly:

```
[dir][len][seq_lo][seq_hi][content...][checksum][EOM]  + zero padding up to 64 bytes
```

- **`dir`**: `0x01` for host→device (OUT), `0x02` for device→host (IN) — the first byte always
  distinguishes direction, useful as an anchor for reading the rest.
- **`len`**: total length of the valid frame (bytes `0`..`len-1`); everything up to 64 bytes is
  zero padding. Lets you immediately discard all the trailing "junk" of every packet.
- **`seq_lo`, `seq_hi`**: a 16-bit **little-endian** counter, shared between OUT and IN, that
  increments by **+1 on every single USB transaction** in strict order. Starts at a fixed value
  observed at device power-on (`0x0c12` = 3090, probably due to enumeration/early-init traffic
  before the application protocol starts — doesn't look random, but wasn't investigated
  further).
- **`EOM`** (end of message): `0xfe` for OUT frames, `0xfd` for IN frames — a second, independent
  way to check direction and frame validity.

At this point only one mysterious byte remains: the **checksum**, the last one before the EOM.

## 7. The checksum: where blind statistical analysis got stuck

The checksum was the slowest part of the work. Every simple, obvious hypothesis was tried against
the real capture data and was **falsified**:

- XOR of all the bytes in the frame → doesn't match.
- Simple sum (mod 256) → doesn't match.
- Two's complement of the sum → doesn't match.

None of these hypotheses hold up against a consistent sample of packets. At this point, pure
statistical analysis (trying formulas and checking them against the data) stopped being
productive: it was necessary to look at **how the software actually computes it**, not guess it
from the outside.

## 8. Disassembling the Windows binary with radare2

The file `nfcPro_wbw.exe` (the downloaded official installer/software) is a PE32 that uses hidapi
(seen in step 3). Opening it with **radare2** and looking for calls to the HID write functions
(`hid_write`), the chain is found:

```
fcn.0040ef90  →  fcn.00402ad0  →  hid_write
```

`fcn.0040ef90` is the function that **builds the packet** before sending it: sets `dir`, `len`,
the `seq` counter, copies the content, and finally computes the last byte before the EOM. From
here the real formula can be read:

```
checksum = NOT( sum of all bytes from dir to the end of content )  &  0xFF
```

That is, the **one's complement** of the sum (not two's complement, which had already been
ruled out in the previous step — an easy detail to mix up if you trust your memory of checksum
theory instead of reading the actual code). Verified immediately against all **2802 packets** of
the capture: 100% match. The device itself strictly validates the checksum — a follow-up test
with a single altered bit in the checksum (with correct `seq`/content otherwise) produces **no
response at all** from the device, confirming the formula found isn't "decorative" but actually
enforced.

## 9. What's inside the "content": an encapsulated PN532 frame

With framing and checksum solved, the application payload remained to be understood. Decoding it
reveals a standard **PN532 frame** encapsulated inside (the most common NFC chip in the world,
also used by the Raspberry Pi and countless commercial readers):

```
ff 00 00 00 LEN TFI PD...
```

where `LEN` is the number of `TFI`+`PD` bytes, `TFI` is `0xd4` (host→PN532) or `0xd5`
(PN532→host), followed by the real PN532 commands: `0x4a` (`InListPassiveTarget`), `0x40`
(`InDataExchange`), `0x08` (`WriteRegister`), `0x06` (`ReadRegister`), `0x32` (`RFConfiguration`).
IN frames (device→host) don't have the `ff 00 00 00 LEN` prefix: the PN532 frame starts right
after our wrapper's header.

This is the key moment of the reverse engineering: the device doesn't have a "mysterious,
proprietary" protocol for talking to cards — it just has a **custom USB-HID wrapper** (the one
decoded in steps 6-8) around a standard, well-documented PN532 protocol. From here on, knowing
PN532 (Mifare authentication with `60`/`61` + 6-byte key + UID, standard block read, etc.) is
enough to build any command.

## 10. Verification: byte-for-byte replay on real hardware

First rule of reverse-engineering binary protocols: **don't trust the theory, verify on the
hardware**. With a freshly reconnected device (clean power-cycle), a faithful replay of the
entire capture was done via `/dev/hidraw1`:

> **1401/1401 OUT/IN pairs match exactly** the entire PN532 read cycle with the same EBIP card
> from the original capture.

Script used: [`replay.py`](replay.py).

## 11. The decisive proof: building a command from scratch

The byte-for-byte replay only proves that the *copied* bytes work — it doesn't prove the
checksum formula was actually understood, it could just be a lucky coincidence on the observed
sample. The real test: after replaying the initial handshake (the first ~48 exchanges, required
before the device accepts application commands), build a PN532 `InListPassiveTarget` command
**entirely in Python, zero bytes copied from the capture**, computing `seq` and checksum from
scratch with the formula found in step 8.

Result: the device accepts it and correctly returns the card's UID. The formula is **general**,
not an artifact of the observed capture. Script used: [`nfc_tool2.py`](nfc_tool2.py).

Empirical note gathered during these tests: the device requires the initial handshake (sequence
of commands `68 xx` / `69 xx` / `62 01 06...` / `40 50 04 05...`) to have been performed at
least once after power-on before it accepts PN532 commands (`d4`/`d5`) — not tested whether this
is strictly necessary. The device also doesn't seem to tolerate sequences of
malformed/rejected packets well: during testing, a power-cycle was sometimes needed to get back
to a known state.

## 12. From replay to a generic tool

At this point the protocol is understood well enough to write a **generic** reader, with no
dependency on the original capture: [`nfc_read.py`](nfc_read.py) builds every command from
scratch (handshake, `InListPassiveTarget`, authentication, read) using only the checksum formula
and PN532 syntax, not a single hardcoded byte copied from Wireshark.

Main functions:
- `sync()` — finds the `seq` expected by the device by probing around the known boot value
  (`0x0c12`, ±200), useful both cold and if a previous session wasn't closed cleanly.
- `init_handshake()` — replicates the 4 initial queries/config commands observed in the
  capture.
- `read_card(key, sectors, key_type)` — `InListPassiveTarget`, then for each sector:
  authentication (Key A/B) and reading the 4 blocks.

Successfully tested on the same EBIP card: UID `45:3E:39:51`, 64/64 blocks read across 16
sectors with the default key, data identical to what was observed in the original Windows
capture.

## 13. Exploring the rest of the official GUI's features

The official software ("Super RFID Copier NS208" / "NFC Copy v2023.03.14.01", observed via Wine
— it crashes on the real device as explained in step 3, but the GUI still opens) has, in the
"IC Card" section (13.56MHz), several buttons beyond simple reading: *Start decoding*
(DarkSide/nested attack), *Card number*, *Write card*, *Lock UFUID*, *Format card*, *Import
dump*, *Save data*. There's also a separate "ID Card" section for **125kHz**, a distinct USB
protocol (see step 15).

With the wrapper + PN532 protocol already in hand, implementing most of these features is "just"
applying standard PN532/Mifare commands through the already-solved wrapper — it requires no new
framing reverse-engineering, only knowledge of the Mifare Classic protocol:

- [`nfc_keycheck.py`](nfc_keycheck.py) — dictionary attack with known default Mifare keys
  (mfoc-style).
- [`nfc_write_uid.py`](nfc_write_uid.py) — rewrites block 0 with a new UID (recalculating the
  BCC), only works on magic/CUID cards that allow it.
- [`nfc_write_dump.py`](nfc_write_dump.py) + `nfc_read.py`'s `--save` flag — full backup/restore
  in JSON format.
- [`nfc_format.py`](nfc_format.py) — zeroes data blocks and restores standard trailers
  (`FFFFFFFFFFFF` + `FF0780` + GPB) for every sector, never touching block 0.

**Lock UFUID was not implemented**: it's not a standard Mifare/PN532 command, it's a chip-specific
"backdoor" command for magic (UFUID) cards, different per manufacturer, and not present in any
capture available so far. It's also an **irreversible** operation (the card loses the ability to
rewrite its UID). It would need a dedicated USBPcap capture of that specific button, on an
expendable card — not attempted, by explicit decision not to risk a card without first having
the command verified.

## 14. Instead of reimplementing Crypto1: a bridge to libnfc/mfoc

The official GUI's "Start decoding" button is a DarkSide/nested attack to recover *unknown*
Mifare keys (the Crypto1 cipher). Reimplementing it from scratch would have been a project of its
own — instead, since our device speaks PN532 under the wrapper, it makes more sense to **reuse**
the already mature, tested implementation in `libnfc`/`mfoc`.

[`pn532_bridge.py`](pn532_bridge.py) acts as a translator between two protocols on the PN532
wire:

- A pair of virtual PTYs (created with `socat`, automated by
  [`run_with_libnfc.sh`](run_with_libnfc.sh)): one end is used by `libnfc` as
  `LIBNFC_DEFAULT_DEVICE=pn532_uart:<path>`, the other is read by the bridge.
- The bridge parses standard **PN532-over-UART** frames (`00 00 ff LEN LCS TFI..PD DCS 00`, the
  format expected by libnfc's `pn532_uart` driver), forwards `TFI`+`PD` to the real device
  through our wrapper, and rebuilds a genuine PN532 frame for the response — including
  synthesizing the ACK frame (`00 00 ff 00 ff 00`) that the UART protocol requires and that our
  device never sends on its own.
- A detail discovered early and handled here: the device's firmware always appends a
  non-standard `90 00` suffix to every PN532 response — the bridge strips it before passing it
  to libnfc.
- Some commands required by libnfc for handshake/cleanup but not supported by the device's
  firmware are **simulated locally** by the bridge: `SAMConfiguration` (`0x14`) → fixed response
  `d5 15`; `InRelease` (`0x52`) → `d5 53 00`; `PowerDown` (`0x16`) → `d5 17 00`; `Diagnose` /
  communication-test (`0x00`, `NumTst=0`) → dynamic echo of `NumTst`+data (exact format found by
  reading `pn53x_check_communication()` in the [libnfc](https://github.com/nfc-tools/libnfc)
  source, `libnfc/chips/pn53x.c`).

Successfully tested: `nfc-list` correctly detects the card's UID/ATQA/SAK; `mfoc` cracking and
dumping an entire card (16/16 sectors, standard `.mfd`) through the bridge.

**Honest limitation**: all available test cards use the default key `FFFFFFFFFFFF`, so `mfoc`
already resolves them in the dictionary-attack phase — the real darkside/nested algorithm for
unknown keys has never actually been exercised, only the transport infrastructure is validated
end-to-end.

## 15. The front still open: 125kHz

The official GUI's "ID Card" section handles **125kHz** cards (EM4100/T5577?), an application
USB protocol distinct from the 13.56MHz one. A first dedicated capture
([`pcap.lettura.ebip.pcapng.125k.pcapng`](pcap.lettura.ebip.pcapng.125k.pcapng), 286 packets)
confirmed that the USB-HID **wrapper** (checksum/framing/seq) is the same one already decoded
above — there was no need to repeat steps 6-8 — but the application content is different and
remains only partially understood: a custom command `0x65` sent in a loop during polling was
identified, but the available capture never shows an actual tag being detected, and live tests
with a physical tag produced no response different from the idle baseline. Full details in
`NOTES.md`.

## In summary: the method, not just the result

If there's one thing generalizable from this work to any other "mysterious" USB-HID device:

1. **Understand the shape first** (USB descriptor, report size, endpoints) — it costs little and
   narrows the hypothesis space.
2. **Don't guess blindly without a verification signal** — a hypothesis that can't be falsified
   (e.g. "maybe this command is needed but I see no reaction") isn't a useful hypothesis, it's
   just wasted time.
3. **Real traffic capture beats any static analysis** when available — every hypothesis about
   the framing was confirmed or disproven against real packets, not against a theoretical model.
4. **When the data isn't enough, read the code** — the checksum formula wasn't guessed, it was
   read from disassembly of the original binary.
5. **Always verify on real hardware**, both with a faithful replay and with commands built from
   scratch — the second proof is the one that really counts, because it rules out coincidence.
6. **Reuse what already exists** (libnfc/mfoc for Crypto1) instead of reimplementing mature
   algorithms that are already available, when the problem reduces to "translating a
   transport".

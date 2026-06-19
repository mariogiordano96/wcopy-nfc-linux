# USB RFID/NFC reader on Kali Linux — investigation status

## Device
- **NSCCN "wCopy Smart Reader"**, USB ID `0416:b030` (Winbond, a brand reused by many Chinese clones)
- Official software: **nfcPro.exe** ("WBW NFC"), also distributed by other sites/brands
  (nsccn.com, nfccopy.com, nfcreader.ourword.press) — it's a generic tool reused by several
  manufacturers who resell the same OEM hardware
- Composite USB device, two interfaces:
  - Interface 0: **HID** (Interrupt IN 0x81 / OUT 0x02, 64 bytes, no Report ID, no Feature Report)
    → kernel bind: `hid-generic`, exposed as `/dev/hidraw1`
  - Interface 1: **Mass Storage** (the "USB stick" with autorun) → `/dev/sda`,
    contains only a `.url` file pointing to the Windows software download

## HID report descriptor (read via ioctl HIDIOCGRDESC)
```
05 01 09 00 a1 01 15 00 25 ff 19 01 29 08 95 40 75 08 81 02 19 01 29 08 91 02 c0
```
= Generic Desktop Page, Usage 0x00 (Undefined), 64-byte Input report, 64-byte Output
report, **no Report ID, no Feature Report**. A "generic" descriptor typical of
many cheap USB-HID boards (e.g. the Microchip Generic HID template).

## Why Wine doesn't work
- The Windows program uses the open-source **hidapi** library (`hid_open`, `hid_read`,
  `hid_get_feature_report`...) — confirmed by running `strings` on the binary
- Wine (`winebus`) **never enumerates** our device (VID 0416/PID b030) in the standard
  HID list, even though permissions on `/dev/hidraw1` are correct (verified with
  `WINEDEBUG=+hid,+setupapi,+winebus`)
- Most likely hypothesis: the Linux kernel interprets the report descriptor (Generic Desktop
  Page) as a device with absolute axes and creates an evdev node too
  (`/proc/bus/input/devices` shows `EV=9`, `ABS` bit set) — Wine probably classifies the
  device as "joystick-like" and excludes it from standard HID enumeration to avoid
  duplicates with its own SDL/joystick backend
- The program always crashes at the same address (`0041393D`, a read page fault at
  offset +8 — a typical null pointer/vtable dereference), consistent with: the HID
  reader list is empty → the app accesses an object/device it never found

## What did NOT work
- "Blind" reverse engineering: tried building frames inspired by the protocol of
  [`charlysan/pyrfidhid`](https://github.com/charlysan/pyrfidhid) (a library for similar
  Chinese HID RFID readers, default VID/PID `ffff:0035`) — but that library uses **Feature
  Report**, which our descriptor doesn't define at all. Test frames (beep, read) adapted
  to 64-byte Input/Output Reports produced no response and no physical reaction
  (no beep) — no signal to iterate on, so nothing reliable came out of it.

## System setup already done (persistent)
- `usbmon` module loaded (`sudo modprobe usbmon`) — needs reloading on every reboot if
  USB traffic needs to be captured again
- `/dev/usbmon*` permissions → `wireshark` group (manual fix via chgrp/chmod, **not
  persistent across reboots**, would need a udev rule to make it permanent)
- **Persistent** udev rule already installed: `/etc/udev/rules.d/99-rfid-reader.rules`
  → grants the `plugdev` group access to `/dev/hidraw*` for VID:PID `0416:b030`

## Working files (folder `~/wcopy_re/`)
- `nfcPro_wbw.exe` — downloaded official installer/software (PE32, uses hidapi)
- `pyrfidhid_core.py` — reference code from the open-source project (different
  protocol, but the SOM/EOM/XOR-CRC framing was reusable as a starting hypothesis)
- `read_descriptor.py` — script that reads the HID report descriptor via ioctl
- `probe.py` — test script for sending frames and listening for responses on `/dev/hidraw1`
  (no destructive commands, only reads/beeps)
- `capture.pcapng`, `capture2.pcapng` — usbmon captures of the Wine attempts (no
  useful traffic: the device is never contacted on the HID endpoint, only SCSI
  polling of the mass storage)
- `wine_run*.log` — Wine debug logs (various attempts)

## Decided next step
Capture the **real** USB traffic between the official software and the device on an
actual **Windows machine** (even a temporary VM with USB passthrough), using Wireshark +
USBPcap, during a "Read" operation with an NFC card placed on the reader. Once the
`.pcapng` file with the real command/response bytes is obtained, write a Python script
(via `/dev/hidraw1`, direct access, no kernel driver to write) that replays the
protocol on Kali.

**Status: Windows capture provided and successfully analyzed — protocol fully decoded.**

## Windows capture analyzed (`pcap.lettura.ebip.pcapng`, 2026-06-17)
USBPcap from Windows 10, a successful read of an EBIP card (Mifare Classic, UID `45:3E:39:51`)
with the official app. 2802 HID interrupt packets (64 bytes) on endpoint 0x02 (OUT)/0x81 (IN).

### Packet structure (100% decoded, verified against all 2802 packets)
```
[dir][len][seq_lo][seq_hi][content...][checksum][EOM]  + zero padding up to 64 bytes
```
- `dir`: `0x01` = host→device (OUT), `0x02` = device→host (IN)
- `len`: total length of the valid frame (bytes 0..len-1), the rest is padding
- `seq_lo`,`seq_hi`: a 16-bit **little-endian** counter, shared, incremented by **+1 on every
  single USB transaction** (both OUT and IN), in strict order. Starts at a fixed value at
  device power-on (observed: always `0x0c12` = 3090 — probably due to enumeration/early-init
  traffic before the application protocol starts, not random).
- `EOM`: `0xfe` for OUT frames, `0xfd` for IN frames
- **checksum**: `NOT(sum of all bytes from `dir` to the end of `content`) & 0xFF`
  (one's complement of the sum, not two's complement). **Strictly validated by the device**:
  a single altered bit in the checksum (even with correct seq/content) → no response at all.
  Formula found by reading the `nfcPro_wbw.exe` binary (`~/wcopy_re/`) with radare2:
  function `fcn.0040ef90` (calls `fcn.00402ad0` → `hid_write`), verified 100% against all
  2802 packets of the capture.
- **`content`**: a standard **PN532 frame** is encapsulated inside: `ff 00 00 00 LEN TFI PD...`
  where `LEN` = number of TFI+PD bytes, `TFI`=`0xd4` (host→PN532) or `0xd5` (PN532→host), followed
  by the real PN532 commands (e.g. `0x4a`=InListPassiveTarget, `0x40`=InDataExchange,
  `0x08`=WriteRegister, `0x06`=ReadRegister, `0x32`=RFConfiguration). IN frames (device→host)
  don't have the `ff 00 00 00 LEN` prefix, the PN532 frame starts right after the header.
- MIFARE commands observed: authentication with default key `FFFFFFFFFFFF` (InDataExchange
  Mifare-auth format with explicit UID: `60/61 BLOCK KEY(6) UID(4)`), standard block reads.

### Validated on real hardware (Kali, `/dev/hidraw1`)
- **Byte-for-byte replay of the whole capture: 1401/1401 OUT/IN pairs match exactly**
  (including the entire PN532 read cycle with the same EBIP card) — starting from a device
  that was just freshly reconnected (clean power-cycle).
- **Command built from scratch with the checksum formula**: after a faithful replay of the
  initial handshake (the first ~48 exchanges), a PN532 `InListPassiveTarget` built entirely in
  Python (no bytes copied from the capture) was accepted by the device and correctly returned
  the card's UID. Confirms the formula is general, not just "decorative".
- Working scripts: `~/card_reader/replay.py` (faithful replay), `~/card_reader/nfc_tool2.py`
  (from-scratch command construction + partial handshake replay).
- **Important note**: the device seems to require that the initial handshake (sequence of
  commands `68 xx`/`69 xx`/`62 01 06...`/`40 50 04 05...`) be performed at least once after
  power-on before it accepts PN532 commands (`d4`/`d5`) such as InListPassiveTarget — not
  tested whether this is strictly necessary or whether InListPassiveTarget can be sent directly
  on a freshly-powered device. The device also doesn't seem to tolerate malformed/rejected
  packets well in sequence (a power-cycle was needed for clean recovery during tests) — to be
  verified whether this matters for normal use.

### Working generic script: `nfc_read.py`
Generic Mifare Classic reader for the wCopy Smart Reader, **no dependency on any specific
capture** — every command (handshake, InListPassiveTarget, auth, read) is built from scratch
with the decoded checksum formula. Features:
- `sync()`: finds the seq expected by the device by probing around the known boot value
  (`0x0c12`), useful both on a freshly-connected device and if the previous session wasn't
  closed cleanly (search radius ±200).
- `init_handshake()`: replicates the 4 initial queries/config commands observed in the
  capture (`0x68` get-firmware-string, `0x69` get-serial-string, `0x62`/`0x40` init/config
  commands), with hardcoded contents (no external files needed).
- `read_card(key, sectors, key_type)`: InListPassiveTarget → for each sector, authenticate
  (Key A/B, default `FFFFFFFFFFFF`) and read the 4 blocks.
- CLI: `python3 nfc_read.py [--key HEX12] [--key-type A|B] [--sectors 0-15]`

**Successfully tested** (2026-06-17) on the captured EBIP card: UID `45:3E:39:51`, authenticated
and read 64/64 blocks across 16 sectors with the default key. Data identical to what was
observed in the original Windows capture (data blocks at zero, sector trailer with standard
access bits `FF 07 80 69` — the test card appears to be "blank"/sample, not a script issue).

### Known limits / to investigate further
- Not tested whether `init_handshake()` is strictly necessary before `list_passive_target()`
  on a genuinely fresh device (never tried skipping it).
- A single key/type is used for all sectors passed to `read_card()` — if a card uses
  different keys per sector, the CLI would need extending to accept a sector→key map.
- No automatic retry/resync mid-read if a single command times out (it simply aborts that
  sector).

### Features added after analyzing the official GUI (via Wine, screenshots)
Official app = "Super RFID Copier NS208" (NFC Copy v2023.03.14.01). "IC Card" section
(13.56MHz, the one reverse-engineered here) with buttons: Start decoding (DarkSide/nested
attack), Card number, Write card, Lock UFUID, Format card, Import dump, Save data. A separate
"ID Card" section for **125kHz** (EM4100/T5577?) — a completely different USB protocol, never
captured.

Implemented and tested live:
- `nfc_keycheck.py`: dictionary attack with known default Mifare keys (mfoc-style).
- `nfc_write_uid.py`: rewrites block 0 with a new UID (recalculates the BCC) — magic/CUID
  cards only.
- `nfc_read.py --save FILE.json` + `nfc_write_dump.py`: full dump backup/restore.
- `nfc_format.py`: zeroes data blocks and restores standard trailers (`FFFFFFFFFFFF` +
  `FF0780` + GPB) for every sector, block 0 never touched.

### Not implemented: Lock UFUID
**Command unknown** — it's not a standard Mifare/PN532 command, it's a chip-specific
"backdoor" command for magic (UFUID) cards, different per manufacturer. Not present in the
`pcap.lettura.ebip.pcapng` capture (verified: only already-known commands appear). An
**irreversible** operation (the card loses the ability to rewrite its UID). Would need a
dedicated USBPcap capture of that specific button, on an expendable card, to decode it —
**not attempted**, paused at the user's request (2026-06-17).

### DarkSide/nested attack: bridge to libnfc/mfoc (working)
Instead of reimplementing the Crypto1 cryptographic attack from scratch, `pn532_bridge.py`
translates the **standard PN532-over-UART** protocol (the one expected by libnfc's
`pn532_uart` driver) into our USB-HID framing, so we can use `mfoc`/`mfcuk`/`nfc-list`
directly (Kali packages: `libnfc-bin`, `libnfc-dev`, `mfoc`).

**How it works:**
- A pair of virtual PTYs created with `socat` (`run_with_libnfc.sh` automates this): one end
  goes to `libnfc` (`LIBNFC_DEFAULT_DEVICE=pn532_uart:<path>`), the other is read by
  `pn532_bridge.py`.
- The bridge parses standard PN532-over-UART frames (`00 00 ff LEN LCS TFI..PD DCS 00`),
  forwards the TFI+PD to the real device via our `Reader._pn532()`, and rebuilds a genuine
  PN532 frame for the response — including synthesizing the ACK frame (`00 00 ff 00 ff 00`)
  that the UART protocol requires and that our device never sends on its own.
- **Important**: the device's firmware always appends a non-standard `90 00` suffix to every
  PN532 response (noticed from the start) — the bridge strips it before passing the response
  to libnfc.
- **Commands not supported by the device's firmware, simulated locally by the bridge** (not
  needed for actual card operations, only for libnfc's handshake/cleanup):
  `SAMConfiguration` (0x14) → fixed response `d5 15`; `InRelease` (0x52) → `d5 53 00`;
  `PowerDown` (0x16) → `d5 17 00`; `Diagnose`/communication-test (0x00, NumTst=0) → dynamic
  echo of NumTst+data (exact format found by reading `pn53x_check_communication()` in the
  libnfc source, https://github.com/nfc-tools/libnfc, file `libnfc/chips/pn53x.c`).
- Usage: `./run_with_libnfc.sh nfc-list` or `./run_with_libnfc.sh mfoc -O dump.mfd`.

**Successfully tested** (2026-06-17): `nfc-list` correctly detects the card (UID, ATQA, SAK).
`mfoc` cracked/dumped an entire card (16/16 sectors, standard 1024-byte `.mfd` format,
compatible with the whole Mifare ecosystem — Proxmark, MCT, etc.) through the bridge.

**Honest limitation**: all available test cards use the default key `FFFFFFFFFFFF` on every
sector, so `mfoc` resolves them during the dictionary-attack phase — **the real
darkside/nested algorithm (for unknown keys) has never actually been exercised**, only the
transport infrastructure is validated. Testing it for real would need a card with at least
one non-default-key sector. `nfc-list` also shows errors ("Unexpected PN53x reply") during
its own ISO14443B probe phase — irrelevant to `mfoc` (which only works on ISO14443A) but
worth keeping in mind if other, more generic libnfc tools are used.

## 125kHz "ID Card" mode — partial analysis (unsolved)

The official software has a separate "ID Card" section for **125kHz** cards (EM4100/T5577?),
distinct from the 13.56MHz "IC Card" section reverse-engineered above. USB protocol never
captured until this point.

A first Windows USBPcap capture of this mode was obtained
(`pcap.lettura.ebip.pcapng.125k.pcapng`, 286 HID packets, ~74s), with the following findings:

- **USB-HID wrapper identical to the 13.56MHz side**: checksum formula, framing, and `seq`
  counter verified 100% against all 286 packets of this capture — not a separate protocol at
  the transport level, only the application content differs.
- Identified a new custom command **`0x65`** (fixed 10-byte argument
  `05 1e 48 e8 01 00 81 01 18 01`), sent in a tight loop together with the already-known
  init/config command `0x40` (same arguments as in `init_handshake()`) — this loop is what
  runs while the official software's "ID Card" section is waiting/polling for a 125kHz tag.
- **Unsolved**: this specific capture never shows an actual tag being detected — the response
  to `0x65` (`05 31 00 53 56 11`) stays constant for the whole duration of the capture, so the
  "tag present" response format is still unknown.
- Tried live-replaying the same `0x65`/`0x40` poll loop against the real hardware with a real
  125kHz tag physically placed on the reader (two attempts, tag centered/close) — no response
  ever differed from the idle baseline. So either `0x65` isn't actually the read-trigger
  command, or the tag type isn't compatible with this reader, or antenna positioning is more
  finicky than on 13.56MHz. Inconclusive — **it is not proven that `0x65` is the right
  command**.
- A live-probe script (`nfc_id_card.py`, `nfctool.py id-poll`) was written and tested this
  way, then **removed at the user's request** since it didn't yield results — don't recreate
  it speculatively; if resuming this work, ask the user first whether to retry the live-probe
  approach or go straight for a dedicated fresh Windows capture (the more reliable next step,
  capturing the whole "ID Card" → Read flow with the tag on the reader from before the button
  press to a confirmed-successful read, ideally with the GUI showing the tag's data on screen
  so the capture can be cross-checked against a known-good value).

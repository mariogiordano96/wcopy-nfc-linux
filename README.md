# wCopy NFC Reader on Linux

![Platform](https://img.shields.io/badge/platform-Linux-blue)
![Python](https://img.shields.io/badge/python-3-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
![Status](https://img.shields.io/badge/status-reverse%20engineered-orange)
[![GitHub stars](https://img.shields.io/github/stars/mariogiordano96/wcopy-nfc-linux?style=social)](https://github.com/mariogiordano96/wcopy-nfc-linux/stargazers)

A cheap $10 USB NFC/RFID reader (the "wCopy Smart Reader", sold under various Chinese brands —
NSCCN, nfccopy.com, etc.), whose official software is **Windows-only** and doesn't work under
Wine, spoken to directly from Linux — protocol decoded from scratch by analyzing a USB capture
and disassembling the original binary.

No kernel driver, no exotic dependency: just the Python 3 standard library and
`/dev/hidraw1`.

```
$ python3 nfctool.py read
UID: 45:3E:39:51
Sector 00: ████████████████████████████████████████ OK (default key)
Sector 01: ████████████████████████████████████████ OK (default key)
...
```

Prefer a GUI? `python3 nfc_gui.py` wraps every command above in a GTK3 front-end:

![wCopy NFC Tool GUI, Read tab](nfc-gui.png)

## Why this project exists

These generic USB-HID readers are everywhere on AliExpress/Amazon, cost a few euros, and work
great — but the software bundled with them is a closed Windows executable, often unsafe to run
(asks you to disable your antivirus, bundled in opaque installers) and simply **unusable** on
Linux or macOS. The chip underneath is almost always the same standard PN532 used by the
Raspberry Pi, too — the problem isn't the hardware, it's just a proprietary USB-HID wrapper on
top of an otherwise well-documented protocol.

This repository solves that problem once and for all for VID:PID `0416:b030`: the protocol was
decoded by reading a real USB capture and disassembling the original software, then verified
byte-for-byte on physical hardware. The full step-by-step story — from the first `lsusb` to the
checksum formula found with radare2 — is in
[`REVERSE_ENGINEERING.md`](REVERSE_ENGINEERING.md). The dry technical reference (bytes, offsets,
formulas, known limits) is in [`NOTES.md`](NOTES.md).

## Compatibility with other cheap readers

This repo has only been tested against VID:PID `0416:b030`. That said, the chip underneath is a
generic PN532, and the official software (`nfcPro.exe` / "WBW NFC" / "Super RFID Copier") is
reused, rebranded, by several different sellers (NSCCN, nfccopy.com, nfcreader.ourword.press,
and others) on top of what looks like the same OEM reference design. So it's quite likely that
other cheap NFC readers sold under a different brand name — possibly even with a different
VID:PID — speak the exact same USB-HID wrapper protocol decoded here. This hasn't been verified
on any other device: if you have one of these clones, please open an issue with the output of
`lsusb -v` and whether `nfctool.py read` works for you, so support can be extended/documented.

## What you can do

- **Read** a Mifare Classic card (UID, all sectors, with a known key).
- **Find the key** with a dictionary attack against the most common default keys (mfoc-style).
- **Crack unknown keys** with the DarkSide/nested attack, via a bridge to `libnfc`/`mfoc` (reusing
  its mature Crypto1 implementation instead of reinventing it).
- **Full backup and restore** of a card to/from JSON.
- **Rewrite the UID** on magic/CUID cards.
- **Format** a card (zero out data, restore factory trailers).
- **Read a 125 kHz EM4100/T5577 ID card** (`read-id`) on readers that answer the
  `0x65` LF poll command (verified live on `wCopy NSR106-HIDIC V805N`).
- All of the above also available from a **GTK3 GUI** ([`nfc_gui.py`](nfc_gui.py)), in addition
  to the CLI.

Not implemented/unresolved (see `NOTES.md` for details): **Lock UFUID** (a chip-specific
backdoor command, never captured) and **125 kHz writing / other LF card types** (ID reading
works, see `read-id`).

## Installation

### 1. Device permissions

Create the udev rule (one-time, persists across reboots):

```
sudo tee /etc/udev/rules.d/99-rfid-reader.rules <<'EOF'
SUBSYSTEM=="hidraw", ATTRS{idVendor}=="0416", ATTRS{idProduct}=="b030", MODE="0660", GROUP="plugdev"
EOF
sudo udevadm control --reload-rules
sudo udevadm trigger
```

Make sure your user is in the `plugdev` group (`groups` to check, `sudo usermod -aG plugdev $USER`
otherwise — then log out/in).

Reconnect the reader after installing the rule. Verify with:

```
lsusb -d 0416:b030
ls -l /dev/hidraw1   # must belong to the plugdev group
```

> The device shows up as composite: an HID interface (the one we use, `/dev/hidraw*`) and a
> Mass Storage interface (the "USB stick" with the Windows installer — not needed, you can
> ignore it).

### 2. Python

All the main scripts (`nfc_*.py`, `pn532_bridge.py`) only use the Python 3 **standard library**
— no pip dependencies. The GUI ([`nfc_gui.py`](nfc_gui.py)) uses GTK3
(`python3-gi`/`gir1.2-gtk-3.0`, typically already present on a desktop distro).

### 3. (Optional) libnfc + mfoc, for the DarkSide/nested attack

Only needed if you want to use `run_with_libnfc.sh` (unknown-key attack via `mfoc`/`mfcuk`, or
simply `nfc-list` as an alternative to `nfc_read.py`):

```
sudo apt-get install -y libnfc-bin libnfc-dev mfoc socat
```

(`mfcuk` is available the same way if you want it too, not installed by default here.)

## Usage

**Single entry point: `nfctool.py`.** Every operation goes through here, with one subcommand
each. Default device `/dev/hidraw1` (override with `--dev` on every subcommand). Alternatively,
`python3 nfc_gui.py` opens the GUI.

```
$ python3 nfctool.py --help
usage: nfctool.py [-h]
                  {read,keycheck,read-id,write-uid,write-dump,format,mfoc,gui} ...

Single entry point for the wCopy NFC reader: read, write, format Mifare Classic cards, and run libnfc/mfoc for unknown-key attacks.

positional arguments:
  {read,keycheck,read-id,write-uid,write-dump,format,mfoc,gui}
    read                read a card and print/save every block
    read-id             read a 125 kHz EM4100/T5577 ID card
    keycheck            try known default keys on every sector
    write-uid           change the UID in block 0 (magic cards only)
    write-dump          restore a saved JSON dump onto a card
    format              reset data blocks and trailers to factory defaults
    mfoc                run mfoc/nfc-list/mfcuk through the libnfc bridge
    gui                 launch the GTK3 graphical interface

options:
  -h, --help            show this help message and exit
```

Help for a specific subcommand: `python3 nfctool.py <command> --help`.

### Reading a card

```
python3 nfctool.py read                       # all 16 sectors, default key FFFFFFFFFFFF
python3 nfctool.py read --sectors 0-3         # only the first 4 sectors
python3 nfctool.py read --key A0A1A2A3A4A5 --key-type B
python3 nfctool.py read --save card.json      # also save a JSON dump (UID+key+blocks)
```

### Reading a 125 kHz ID card (EM4100 / T5577)

```
python3 nfctool.py read-id
```

Prints the 5-byte card ID (hex and decimal). Read-only.

### Don't know the key? Try the known default keys

```
python3 nfctool.py keycheck
```

Tries a dictionary of publicly known Mifare Classic keys (mfoc-style) against every sector and
shows which ones work, then reads the successfully authenticated sectors.

### Full backup / restore of a card

```
python3 nfctool.py read --save card.json
python3 nfctool.py write-dump card.json                    # writes data blocks only (safe)
python3 nfctool.py write-dump card.json --include-trailers # also trailers (risky if you get it wrong)
```

### Changing the UID (magic/CUID cards only)

```
python3 nfctool.py write-uid --uid AABBCCDD
```

Only works on clone cards with a rewritable UID (not on genuine NXP Mifare Classic cards,
where block 0 is locked at the factory — in that case the command fails cleanly).

### Formatting a card (zero data, restore standard trailers)

```
python3 nfctool.py format
```

Never touches block 0 (the UID).

### Unknown-key attack (DarkSide / nested) via mfoc

```
python3 nfctool.py mfoc -- nfc-list           # verify the bridge works
python3 nfctool.py mfoc -- mfoc -O dump.mfd   # full attack, dump in standard .mfd format
```

The `mfoc` subcommand automatically starts the bridge (`pn532_bridge.py` via
`run_with_libnfc.sh`) that translates libnfc's PN532-over-UART protocol into our USB-HID
framing, then runs the libnfc command given after `--` (any tool: `mfoc`, `mfcuk`,
`nfc-list`...). The `.mfd` dump produced by `mfoc` is compatible with the whole Mifare
ecosystem (Proxmark, MIFARE Classic Tool, etc.).

**Known limitation**: the real darkside/nested algorithm has never actually been exercised in
testing (all available cards used the default key, resolved by `mfoc`'s dictionary phase before
the real cryptographic attack is needed). The infrastructure, however, is verified and working
end-to-end.

### Not implemented

- **Lock UFUID**: a chip-specific "backdoor" command for magic cards, not a standard
  PN532/Mifare command, not present in any available capture. See `NOTES.md` for details.
- **125kHz cards**: **ID reading is implemented** (`nfctool.py read-id`, verified live on
  `wCopy NSR106-HIDIC V805N`): the `0x65` poll `FF 00 65 05 1E 48 E8 01 00 81 01 18 01`
  returns `00` with no card and `05 <5-byte ID>` with an EM4100/T5577 card present.
  **Writing** to LF cards is not implemented, and other LF types/readers are untested.

## How it was done

The protocol was decoded by analyzing a USBPcap capture from Windows and disassembling the
official software (`nfcPro_wbw.exe`) with radare2 — not to crack a third party's system, but to
make a device you own work on an operating system other than the one intended by the
manufacturer. The full step-by-step story is in
[`REVERSE_ENGINEERING.md`](REVERSE_ENGINEERING.md). Technical details, byte layout, and known
limits are in [`NOTES.md`](NOTES.md).

## Underlying scripts and historical scripts

`nfctool.py` is just a thin shell: every subcommand calls the same logic exposed by the
`nfc_read.py`, `nfc_keycheck.py`, `nfc_write_uid.py`, `nfc_write_dump.py`, `nfc_format.py`
modules (each is also directly runnable as a standalone script with the same CLI, if preferred).
`pn532_bridge.py` and `run_with_libnfc.sh` remain separate scripts, invoked by the `mfoc`
subcommand. `nfc_gui.py` is the GTK3 GUI, a front-end to everything above.

`probe2.py`, `probe3.py`, `replay.py`, `nfc_tool.py`, `nfc_tool2.py` are instead the scripts used
during the initial reverse-engineering phase (byte-for-byte replay of the original capture,
checksum testing, etc.). They depend on temporary files (`/tmp/hid_dump_full.tsv`) generated on
the fly from analyzing the capture and aren't meant for regular use — they remain in the repo as
historical documentation of how the decoded protocol was reached (see
`REVERSE_ENGINEERING.md`). For everyday use, use `nfctool.py`.

## Warnings

Only use these tools on cards you own or are explicitly authorized to operate on. Writing,
formatting, and changing the UID are potentially destructive operations — always make a backup
(`nfctool.py read --save`) before writing to a card you care about.

## License

[MIT](LICENSE).

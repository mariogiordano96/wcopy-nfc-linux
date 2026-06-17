#!/usr/bin/env python3
"""GTK3 GUI for the wCopy NFC reader (0416:b030).

Thin GTK wrapper around the existing CLI modules -- no protocol logic lives
here. Every action calls the same Reader methods / do_* functions the CLI
(nfctool.py) uses, so the two stay in sync automatically. The CLI keeps
working independently of this file.
"""
import os
import sys
import threading
import subprocess

import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, GLib

from nfc_read import Reader, sync_and_handshake, parse_sectors, do_read, load_dump
from nfc_keycheck import do_keycheck
from nfc_write_uid import do_write_uid
from nfc_write_dump import do_write_dump
from nfc_format import do_format, DEFAULT_GPB

DEFAULT_DEV = "/dev/hidraw1"


class LogWriter:
    """File-like object that appends text to a Gtk.TextView from any thread."""

    def __init__(self, buffer, view):
        self.buffer = buffer
        self.view = view

    def write(self, text):
        if not text:
            return

        def append():
            self.buffer.insert(self.buffer.get_end_iter(), text)
            self.view.scroll_to_iter(self.buffer.get_end_iter(), 0, False, 0, 0)
            return False

        GLib.idle_add(append)

    def flush(self):
        pass


class NfcWindow(Gtk.Window):
    def __init__(self):
        super().__init__(title="wCopy NFC Tool")
        self.set_default_size(760, 600)
        self.reader = None
        self.busy = False
        self.action_buttons = []

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        root.set_border_width(8)
        self.add(root)

        root.pack_start(self.build_device_row(), False, False, 0)

        notebook = Gtk.Notebook()
        notebook.append_page(self.build_read_tab(), Gtk.Label(label="Read"))
        notebook.append_page(self.build_keycheck_tab(), Gtk.Label(label="Keycheck"))
        notebook.append_page(self.build_write_uid_tab(), Gtk.Label(label="Write UID"))
        notebook.append_page(self.build_write_dump_tab(), Gtk.Label(label="Write Dump"))
        notebook.append_page(self.build_format_tab(), Gtk.Label(label="Format"))
        notebook.append_page(self.build_mfoc_tab(), Gtk.Label(label="mfoc / libnfc"))
        root.pack_start(notebook, False, False, 0)

        scroller = Gtk.ScrolledWindow()
        scroller.set_vexpand(True)
        self.log_buffer = Gtk.TextBuffer()
        log_view = Gtk.TextView(buffer=self.log_buffer)
        log_view.set_editable(False)
        log_view.set_monospace(True)
        scroller.add(log_view)
        root.pack_start(scroller, True, True, 0)
        self.log_writer = LogWriter(self.log_buffer, log_view)

        self.connect("destroy", self.on_destroy)

    # ---- shared helpers --------------------------------------------------

    def labeled_entry(self, container, label_text, default=""):
        row = Gtk.Box(spacing=6)
        row.pack_start(Gtk.Label(label=label_text), False, False, 0)
        entry = Gtk.Entry()
        entry.set_text(default)
        row.pack_start(entry, True, True, 0)
        container.pack_start(row, False, False, 0)
        return entry, row

    def add_browse_button(self, row, entry, action, title):
        btn = Gtk.Button(label="Browse...")

        def on_click(_b):
            dialog = Gtk.FileChooserDialog(title=title, transient_for=self, action=action)
            accept = "_Save" if action == Gtk.FileChooserAction.SAVE else "_Open"
            dialog.add_buttons("_Cancel", Gtk.ResponseType.CANCEL, accept, Gtk.ResponseType.OK)
            if dialog.run() == Gtk.ResponseType.OK:
                entry.set_text(dialog.get_filename())
            dialog.destroy()

        btn.connect("clicked", on_click)
        row.pack_start(btn, False, False, 0)

    def make_key_type_radios(self, container):
        row = Gtk.Box(spacing=6)
        row.pack_start(Gtk.Label(label="Key type:"), False, False, 0)
        a = Gtk.RadioButton.new_with_label_from_widget(None, "A")
        b = Gtk.RadioButton.new_with_label_from_widget(a, "B")
        a.set_active(True)
        row.pack_start(a, False, False, 0)
        row.pack_start(b, False, False, 0)
        container.pack_start(row, False, False, 0)
        return a, b

    def add_run_button(self, container, text, handler):
        btn = Gtk.Button(label=text)
        btn.connect("clicked", handler)
        container.pack_start(btn, False, False, 0)
        self.action_buttons.append(btn)
        return btn

    def set_actions_sensitive(self, sensitive):
        for btn in self.action_buttons:
            btn.set_sensitive(sensitive)

    def ensure_connected(self):
        if self.reader is None:
            self.log_writer.write("Not connected -- click Connect first.\n")
            return False
        return True

    def run_in_background(self, label, fn):
        """Disable inputs, run fn() in a worker thread with stdout redirected
        to the log view, then re-enable inputs. fn may call sys.exit(msg) on
        error (the CLI do_* functions do this) -- caught and logged here."""
        if self.busy:
            return
        self.busy = True
        self.set_actions_sensitive(False)
        self.log_writer.write(f"\n=== {label} ===\n")

        def worker():
            old_stdout = sys.stdout
            sys.stdout = self.log_writer
            try:
                fn()
            except SystemExit as e:
                print(e.code if e.code else "")
            except Exception as e:
                print(f"ERROR: {e}")
            finally:
                sys.stdout = old_stdout
                GLib.idle_add(self.on_action_done)

        threading.Thread(target=worker, daemon=True).start()

    def on_action_done(self):
        self.busy = False
        self.set_actions_sensitive(True)
        return False

    # ---- device row ---------------------------------------------------

    def build_device_row(self):
        row = Gtk.Box(spacing=6)
        row.pack_start(Gtk.Label(label="Device:"), False, False, 0)
        self.dev_entry = Gtk.Entry()
        self.dev_entry.set_text(DEFAULT_DEV)
        row.pack_start(self.dev_entry, True, True, 0)
        self.add_run_button(row, "Connect", self.on_connect_clicked)
        self.status_label = Gtk.Label(label="not connected")
        row.pack_start(self.status_label, False, False, 0)
        return row

    def on_connect_clicked(self, _btn):
        if self.busy:
            return
        dev = self.dev_entry.get_text().strip() or DEFAULT_DEV
        old_reader = self.reader
        self.reader = None
        self.busy = True
        self.set_actions_sensitive(False)
        self.status_label.set_text("connecting...")
        self.log_writer.write(f"\n=== Connect ({dev}) ===\n")

        def worker():
            old_stdout = sys.stdout
            sys.stdout = self.log_writer
            try:
                if old_reader is not None:
                    old_reader.close()
                r = Reader(dev)
                ok = sync_and_handshake(r)
            except Exception as e:
                ok, r = False, None
                print(f"ERROR: {e}")
            finally:
                sys.stdout = old_stdout

            def done():
                self.busy = False
                self.set_actions_sensitive(True)
                if ok:
                    self.reader = r
                    self.status_label.set_text(f"connected (seq=0x{r.seq:04x})")
                else:
                    self.status_label.set_text("not connected")
                return False

            GLib.idle_add(done)

        threading.Thread(target=worker, daemon=True).start()

    def on_destroy(self, _w):
        if self.reader is not None:
            self.reader.close()
        Gtk.main_quit()

    # ---- Read tab -------------------------------------------------------

    def build_read_tab(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        box.set_border_width(8)
        self.read_key, _ = self.labeled_entry(box, "Key (12 hex chars):", "FFFFFFFFFFFF")
        self.read_keytype_a, self.read_keytype_b = self.make_key_type_radios(box)
        self.read_sectors, _ = self.labeled_entry(box, "Sectors (e.g. 0-15):", "0-15")
        self.read_save, save_row = self.labeled_entry(box, "Save to (.json, optional):")
        self.add_browse_button(save_row, self.read_save, Gtk.FileChooserAction.SAVE, "Save dump as")
        self.add_run_button(box, "Read", self.on_read_clicked)
        return box

    def on_read_clicked(self, _btn):
        if not self.ensure_connected():
            return
        key = self.read_key.get_text().strip() or "FFFFFFFFFFFF"
        key_type = "A" if self.read_keytype_a.get_active() else "B"
        sectors_spec = self.read_sectors.get_text().strip() or "0-15"
        save_path = self.read_save.get_text().strip() or None

        def task():
            sectors = parse_sectors(sectors_spec)
            do_read(self.reader, key, key_type, sectors, save_path)

        self.run_in_background("Read", task)

    # ---- Keycheck tab -----------------------------------------------------

    def build_keycheck_tab(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        box.set_border_width(8)
        note = Gtk.Label(label="Try a dictionary of well-known Mifare Classic default keys "
                                "on every sector, then read whatever authenticates.")
        note.set_xalign(0)
        note.set_line_wrap(True)
        box.pack_start(note, False, False, 0)
        self.add_run_button(box, "Run keycheck", self.on_keycheck_clicked)
        return box

    def on_keycheck_clicked(self, _btn):
        if not self.ensure_connected():
            return
        self.run_in_background("Keycheck", lambda: do_keycheck(self.reader))

    # ---- Write UID tab ----------------------------------------------------

    def build_write_uid_tab(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        box.set_border_width(8)
        note = Gtk.Label(label="Only works on 'magic'/UID-changeable (Gen2/CUID) clone cards.")
        note.set_xalign(0)
        box.pack_start(note, False, False, 0)
        self.write_uid_uid, _ = self.labeled_entry(box, "New UID (8 hex chars):")
        self.write_uid_key, _ = self.labeled_entry(box, "Current key (12 hex chars):", "FFFFFFFFFFFF")
        self.add_run_button(box, "Write UID", self.on_write_uid_clicked)
        return box

    def on_write_uid_clicked(self, _btn):
        if not self.ensure_connected():
            return
        uid_hex = self.write_uid_uid.get_text().strip()
        key_hex = self.write_uid_key.get_text().strip() or "FFFFFFFFFFFF"

        def task():
            new_uid = bytes.fromhex(uid_hex)
            if len(new_uid) != 4:
                sys.exit("UID must be exactly 4 bytes (8 hex chars)")
            do_write_uid(self.reader, new_uid, key_hex)

        self.run_in_background("Write UID", task)

    # ---- Write Dump tab ---------------------------------------------------

    def build_write_dump_tab(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        box.set_border_width(8)
        self.dump_path, dump_row = self.labeled_entry(box, "Dump file (.json):")
        self.add_browse_button(dump_row, self.dump_path, Gtk.FileChooserAction.OPEN, "Open dump")
        self.dump_key, _ = self.labeled_entry(box, "Key override (optional):")
        self.dump_keytype_a, self.dump_keytype_b = self.make_key_type_radios(box)
        self.dump_keytype_none = Gtk.CheckButton(label="Use key type from dump file (ignore radio above)")
        self.dump_keytype_none.set_active(True)
        box.pack_start(self.dump_keytype_none, False, False, 0)
        self.dump_block0 = Gtk.CheckButton(label="Include block 0 / UID (magic cards only)")
        box.pack_start(self.dump_block0, False, False, 0)
        self.dump_trailers = Gtk.CheckButton(label="Include sector trailers (risky)")
        box.pack_start(self.dump_trailers, False, False, 0)
        self.add_run_button(box, "Write Dump", self.on_write_dump_clicked)
        return box

    def on_write_dump_clicked(self, _btn):
        if not self.ensure_connected():
            return
        path = self.dump_path.get_text().strip()
        key_override = self.dump_key.get_text().strip() or None
        if self.dump_keytype_none.get_active():
            keytype_override = None
        else:
            keytype_override = "A" if self.dump_keytype_a.get_active() else "B"
        include_block0 = self.dump_block0.get_active()
        include_trailers = self.dump_trailers.get_active()

        def task():
            if not path:
                sys.exit("No dump file selected")
            dump_uid, dump_key_hex, dump_key_type, blocks = load_dump(path)
            key_hex = key_override or dump_key_hex
            key_type_letter = keytype_override or dump_key_type
            do_write_dump(self.reader, blocks, key_hex, key_type_letter, include_block0, include_trailers)

        self.run_in_background("Write Dump", task)

    # ---- Format tab ------------------------------------------------------

    def build_format_tab(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        box.set_border_width(8)
        self.format_key, _ = self.labeled_entry(box, "Current key (12 hex chars):", "FFFFFFFFFFFF")
        self.format_keytype_a, self.format_keytype_b = self.make_key_type_radios(box)
        self.format_sectors, _ = self.labeled_entry(box, "Sectors (e.g. 0-15):", "0-15")
        self.format_gpb, _ = self.labeled_entry(box, "GPB byte (hex):", f"{DEFAULT_GPB:02x}")
        self.add_run_button(box, "Format", self.on_format_clicked)
        return box

    def on_format_clicked(self, _btn):
        if not self.ensure_connected():
            return
        key = self.format_key.get_text().strip() or "FFFFFFFFFFFF"
        key_type = "A" if self.format_keytype_a.get_active() else "B"
        sectors_spec = self.format_sectors.get_text().strip() or "0-15"
        gpb_hex = self.format_gpb.get_text().strip() or f"{DEFAULT_GPB:02x}"

        def task():
            gpb = bytes.fromhex(gpb_hex)
            if len(gpb) != 1:
                sys.exit("GPB must be exactly 1 byte")
            sectors = parse_sectors(sectors_spec)
            do_format(self.reader, key, key_type, sectors, gpb)

        self.run_in_background("Format", task)

    # ---- mfoc / libnfc bridge tab ------------------------------------------

    def build_mfoc_tab(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        box.set_border_width(8)

        row = Gtk.Box(spacing=6)
        row.pack_start(Gtk.Label(label="Command:"), False, False, 0)
        self.mfoc_combo = Gtk.ComboBoxText()
        for text in ["nfc-list", "mfoc (dictionary/nested/darkside attack)", "mfcuk (darkside attack)"]:
            self.mfoc_combo.append_text(text)
        self.mfoc_combo.set_active(0)
        self.mfoc_combo.connect("changed", self.on_mfoc_combo_changed)
        row.pack_start(self.mfoc_combo, True, True, 0)
        box.pack_start(row, False, False, 0)

        self.mfoc_out, out_row = self.labeled_entry(box, "Output .mfd:", "dump.mfd")
        self.add_browse_button(out_row, self.mfoc_out, Gtk.FileChooserAction.SAVE, "Save dump as")
        self.mfoc_out.set_sensitive(False)
        out_row.set_sensitive(False)
        self._mfoc_out_row = out_row

        self.add_run_button(box, "Run", self.on_mfoc_clicked)

        note = Gtk.Label(label="Releases the device for the duration of the run, then reconnects "
                                "automatically when it finishes.")
        note.set_xalign(0)
        note.set_line_wrap(True)
        box.pack_start(note, False, False, 0)
        return box

    def on_mfoc_combo_changed(self, combo):
        is_mfoc = combo.get_active() == 1
        self._mfoc_out_row.set_sensitive(is_mfoc)

    def on_mfoc_clicked(self, _btn):
        if self.busy:
            return
        idx = self.mfoc_combo.get_active()
        if idx == 0:
            command = ["nfc-list"]
        elif idx == 1:
            out = self.mfoc_out.get_text().strip() or "dump.mfd"
            command = ["mfoc", "-O", out]
        else:
            command = ["mfcuk", "-C", "-R", "0:A", "-v", "2"]

        self.busy = True
        self.set_actions_sensitive(False)
        self.log_writer.write(f"\n=== mfoc bridge: {' '.join(command)} ===\n")

        def worker():
            if self.reader is not None:
                try:
                    self.reader.close()
                except Exception:
                    pass
                self.reader = None
                GLib.idle_add(lambda: self.status_label.set_text("disconnected (bridge running)") or False)

            script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "run_with_libnfc.sh")
            try:
                proc = subprocess.Popen([script] + command, stdout=subprocess.PIPE,
                                         stderr=subprocess.STDOUT, text=True, bufsize=1)
                for line in proc.stdout:
                    self.log_writer.write(line)
                proc.wait()
                self.log_writer.write(f"\n(exit code {proc.returncode})\n")
            except Exception as e:
                self.log_writer.write(f"ERROR running bridge: {e}\n")

            dev = self.dev_entry.get_text().strip() or DEFAULT_DEV
            old_stdout = sys.stdout
            sys.stdout = self.log_writer
            try:
                r = Reader(dev)
                ok = sync_and_handshake(r)
            except Exception as e:
                ok, r = False, None
                print(f"ERROR reconnecting: {e}")
            finally:
                sys.stdout = old_stdout

            def done():
                self.busy = False
                self.set_actions_sensitive(True)
                if ok:
                    self.reader = r
                    self.status_label.set_text(f"connected (seq=0x{r.seq:04x})")
                else:
                    self.status_label.set_text("not connected")
                return False

            GLib.idle_add(done)

        threading.Thread(target=worker, daemon=True).start()


def main():
    win = NfcWindow()
    win.connect("destroy", Gtk.main_quit)
    win.show_all()
    win.on_connect_clicked(None)
    Gtk.main()


if __name__ == "__main__":
    main()

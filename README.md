# wCopy NFC Reader su Linux

Strumenti per usare il lettore RFID/NFC USB **"wCopy Smart Reader"** (Winbond, USB ID
`0416:b030` — lo stesso hardware è rivenduto da vari brand cinesi: NSCCN, nfccopy.com, ecc.)
direttamente su Linux, senza il software Windows ufficiale (che non funziona sotto Wine).

Il protocollo USB-HID del device è stato decifrato analizzando una cattura USBPcap da Windows
e disassemblando il software ufficiale (`nfcPro_wbw.exe`) con radare2. Dettagli completi,
cronologia delle scoperte e limiti conosciuti sono in [`NOTES.md`](NOTES.md) — questo file è
solo la guida pratica a installazione e uso.

## Installazione

### 1. Permessi sul device

Crea la regola udev (richiede una volta, persiste tra i reboot):

```
sudo tee /etc/udev/rules.d/99-rfid-reader.rules <<'EOF'
SUBSYSTEM=="hidraw", ATTRS{idVendor}=="0416", ATTRS{idProduct}=="b030", MODE="0660", GROUP="plugdev"
EOF
sudo udevadm control --reload-rules
sudo udevadm trigger
```

Assicurati che il tuo utente sia nel gruppo `plugdev` (`groups` per controllare, `sudo usermod -aG plugdev $USER` altrimenti — poi serve un logout/login).

Ricollega il lettore dopo aver installato la regola. Verifica con:

```
lsusb -d 0416:b030
ls -l /dev/hidraw1   # deve appartenere al gruppo plugdev
```

> Il device compare come composito: un'interfaccia HID (quella che usiamo, `/dev/hidraw*`) e
> una Mass Storage (la "pendrive" con l'installer Windows — non serve, puoi ignorarla).

### 2. Python

Tutti gli script principali (`nfc_*.py`, `pn532_bridge.py`) usano solo la **libreria standard**
di Python 3 — nessuna dipendenza da installare via pip.

### 3. (Opzionale) libnfc + mfoc, per l'attacco DarkSide/nested

Serve solo se vuoi usare `run_with_libnfc.sh` (attacco a chiavi sconosciute via `mfoc`/`mfcuk`,
o semplicemente `nfc-list` come alternativa a `nfc_read.py`):

```
sudo apt-get install -y libnfc-bin libnfc-dev mfoc socat
```

(`mfcuk` è disponibile allo stesso modo se vuoi anche quello, non installato di default qui.)

## Uso

**Punto di ingresso unico: `nfctool.py`.** Tutte le operazioni passano da qui, con un
sottocomando per ciascuna. Aiuto generale: `python3 nfctool.py --help`; aiuto di un
sottocomando: `python3 nfctool.py <comando> --help`. Default device `/dev/hidraw1`
(override con `--dev` su ogni sottocomando).

### Leggere una carta

```
python3 nfctool.py read                       # tutti i 16 settori, chiave default FFFFFFFFFFFF
python3 nfctool.py read --sectors 0-3         # solo i primi 4 settori
python3 nfctool.py read --key A0A1A2A3A4A5 --key-type B
python3 nfctool.py read --save carta.json     # salva anche un dump JSON (UID+chiave+blocchi)
```

### Non conosci la chiave? Provare le chiavi default note

```
python3 nfctool.py keycheck
```

Prova un dizionario di chiavi Mifare Classic pubblicamente note (stile `mfoc`) su ogni settore
e mostra quali funzionano, poi legge i settori autenticati con successo.

### Backup / restore completo di una carta

```
python3 nfctool.py read --save carta.json
python3 nfctool.py write-dump carta.json                    # scrive solo i blocchi dati (sicuro)
python3 nfctool.py write-dump carta.json --include-trailers # anche i trailer (rischioso se sbagli)
```

### Cambiare l'UID (solo carte "magic"/CUID)

```
python3 nfctool.py write-uid --uid AABBCCDD
```

Funziona solo su carte clone con UID riscrivibile (non sulle Mifare Classic NXP originali,
dove block 0 è bloccato in fabbrica — in quel caso il comando fallisce in modo pulito).

### Formattare una carta (azzerare dati, ripristinare trailer standard)

```
python3 nfctool.py format
```

Non tocca mai block 0 (l'UID).

### Attacco a chiavi sconosciute (DarkSide / nested) via mfoc

```
python3 nfctool.py mfoc -- nfc-list           # verifica che il bridge funzioni
python3 nfctool.py mfoc -- mfoc -O dump.mfd   # attacco completo, dump in formato .mfd standard
```

Il sottocomando `mfoc` avvia automaticamente il bridge (`pn532_bridge.py` via
`run_with_libnfc.sh`) che traduce il protocollo PN532-su-UART di libnfc nel nostro framing
USB-HID, poi esegue il comando libnfc indicato dopo `--` (qualsiasi tool: `mfoc`, `mfcuk`,
`nfc-list`...). Il dump `.mfd` prodotto da `mfoc` è compatibile con tutto l'ecosistema Mifare
(Proxmark, MIFARE Classic Tool, ecc.).

**Limite conosciuto**: l'algoritmo darkside/nested vero e proprio non è mai stato esercitato nei
test (tutte le carte disponibili usavano la chiave default, risolta nella fase di dizionario di
`mfoc` prima che serva il vero attacco crittografico). L'infrastruttura però è verificata e
funzionante end-to-end.

### Non implementato

- **Lock UFUID**: comando "backdoor" specifico del chip della carta magic, non standard
  PN532/Mifare, non presente in nessuna cattura disponibile. Vedi `NOTES.md` per i dettagli.
- **Carte 125kHz** (sezione "ID Card" del software originale): protocollo USB mai catturato.

## Script sottostanti e script storici

`nfctool.py` è solo un guscio sottile: ogni sottocomando richiama la stessa logica esposta dai
moduli `nfc_read.py`, `nfc_keycheck.py`, `nfc_write_uid.py`, `nfc_write_dump.py`, `nfc_format.py`
(ciascuno è anche eseguibile direttamente come script standalone con la stessa CLI, se preferito).
`pn532_bridge.py` e `run_with_libnfc.sh` restano script separati, richiamati dal sottocomando
`mfoc`.

`probe2.py`, `probe3.py`, `replay.py`, `nfc_tool.py`, `nfc_tool2.py` sono invece gli script usati
durante la fase di reverse engineering iniziale (replay byte-per-byte della cattura originale,
test del checksum, ecc.). Dipendono da file temporanei (`/tmp/hid_dump_full.tsv`) generati al
momento dall'analisi della cattura e non sono pensati per l'uso normale — restano nel repo come
documentazione storica di come si è arrivati al protocollo decifrato. Per l'uso quotidiano usa
`nfctool.py`.

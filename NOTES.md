# Lettore RFID/NFC USB su Kali Linux — stato indagine

## Dispositivo
- **NSCCN "wCopy Smart Reader"**, USB ID `0416:b030` (Winbond, marca riusata da molti cloni cinesi)
- Software ufficiale: **nfcPro.exe** ("WBW NFC"), distribuito anche da altri siti/brand
  (nsccn.com, nfccopy.com, nfcreader.ourword.press) — è un tool generico riusato da vari
  produttori che rivendono lo stesso hardware OEM
- Dispositivo USB composito, due interfacce:
  - Interfaccia 0: **HID** (Interrupt IN 0x81 / OUT 0x02, 64 byte, no Report ID, no Feature Report)
    → bind kernel: `hid-generic`, esposta su `/dev/hidraw1`
  - Interfaccia 1: **Mass Storage** (la "pendrive" con l'autorun) → `/dev/sda`,
    contiene solo un file `.url` che punta al download del software Windows

## Report descriptor HID (letto via ioctl HIDIOCGRDESC)
```
05 01 09 00 a1 01 15 00 25 ff 19 01 29 08 95 40 75 08 81 02 19 01 29 08 91 02 c0
```
= Generic Desktop Page, Usage 0x00 (Undefined), Input report 64 byte, Output report
64 byte, **nessun Report ID, nessun Feature Report**. Descriptor "generico" tipico di
tante board USB-HID economiche (es. template Microchip Generic HID).

## Perché Wine non funziona
- Il programma Windows usa la libreria open source **hidapi** (`hid_open`, `hid_read`,
  `hid_get_feature_report`...) — confermato da `strings` sul binario
- Wine (`winebus`) **non enumera mai** il nostro device (VID 0416/PID b030) nella lista HID
  standard, nonostante i permessi su `/dev/hidraw1` siano corretti (verificato con
  `WINEDEBUG=+hid,+setupapi,+winebus`)
- Ipotesi più probabile: il kernel Linux interpreta il report descriptor (Generic Desktop
  Page) come un device con assi assoluti e crea un nodo evdev (`/proc/bus/input/devices`
  mostra `EV=9`, bit ABS settato) — Wine probabilmente classifica il device come
  "joystick-like" e lo esclude dall'enumerazione HID standard per evitare doppioni col
  suo backend SDL/joystick
- Il programma crasha sempre allo stesso indirizzo (`0041393D`, page fault su read
  offset +8 — tipica dereferenziazione di puntatore nullo/vtable), consistente con: la
  lista dei reader HID è vuota → l'app accede a un oggetto/device non trovato

## Cosa NON ha funzionato
- Reverse engineering "alla cieca": ho provato a costruire frame ispirati al protocollo
  di [`charlysan/pyrfidhid`](https://github.com/charlysan/pyrfidhid) (libreria per lettori
  RFID HID cinesi simili, VID/PID default `ffff:0035`) — ma quella libreria usa **Feature
  Report**, che il nostro descriptor non definisce affatto. Frame di test (beep, read)
  adattati a Input/Output Report da 64 byte non hanno prodotto nessuna risposta né
  reazione fisica (niente beep) — nessun segnale per iterare, quindi niente di affidabile.

## Setup di sistema già fatto (persistente)
- Modulo `usbmon` caricato (`sudo modprobe usbmon`) — da ricaricare ad ogni riavvio se
  serve ricatturare traffico USB
- Permessi `/dev/usbmon*` → gruppo `wireshark` (fix manuale via chgrp/chmod, **non
  persistente al reboot**, eventualmente serve una regola udev se si vuole rendere fisso)
- Regola udev **persistente** già installata: `/etc/udev/rules.d/99-rfid-reader.rules`
  → dà accesso al gruppo `plugdev` su `/dev/hidraw*` per VID:PID `0416:b030`

## File di lavoro (cartella `~/wcopy_re/`)
- `nfcPro_wbw.exe` — installer/software ufficiale scaricato (PE32, usa hidapi)
- `pyrfidhid_core.py` — codice di riferimento del progetto open source (protocollo
  diverso, ma framing SOM/EOM/XOR-CRC riusabile come ipotesi di partenza)
- `read_descriptor.py` — script che legge il report descriptor HID via ioctl
- `probe.py` — script di test per inviare frame e ascoltare risposte su `/dev/hidraw1`
  (nessun comando distruttivo, solo letture/beep)
- `capture.pcapng`, `capture2.pcapng` — catture usbmon dei tentativi con Wine (nessun
  traffico utile: il device non viene mai contattato sull'endpoint HID, solo SCSI
  polling della mass storage)
- `wine_run*.log` — log di debug di Wine (vari tentativi)

## Prossimo passo deciso
Catturare il traffico USB **reale** tra il software ufficiale e il device su una macchina
**Windows vera** (anche VM temporanea con USB passthrough), usando Wireshark + USBPcap,
durante un'operazione di "Read" con una carta NFC appoggiata. Una volta ottenuto il file
`.pcapng` con i byte veri del comando e della risposta, si scrive uno script Python
(via `/dev/hidraw1`, accesso diretto, niente driver kernel da scrivere) che replica il
protocollo su Kali.

**Stato: cattura Windows fornita e analizzata con successo — protocollo decifrato completamente.**

## Cattura Windows analizzata (`pcap.lettura.ebip.pcapng`, 2026-06-17)
USBPcap da Windows 10, lettura riuscita di una carta EBIP (Mifare Classic, UID `45:3E:39:51`)
con l'app ufficiale. 2802 pacchetti HID interrupt (64 byte) su endpoint 0x02 (OUT)/0x81 (IN).

### Struttura del pacchetto (decifrata al 100%, verificata su tutti i 2802 pacchetti)
```
[dir][len][seq_lo][seq_hi][contenuto...][checksum][EOM]  + padding a zero fino a 64 byte
```
- `dir`: `0x01` = host→device (OUT), `0x02` = device→host (IN)
- `len`: lunghezza totale del frame valido (byte 0..len-1), il resto è padding
- `seq_lo`,`seq_hi`: contatore a 16 bit **little-endian**, condiviso, si incrementa di **+1 ad ogni
  singola transazione USB** (sia OUT che IN), in ordine stretto. Parte da un valore fisso al
  power-on del device (osservato: sempre `0x0c12` = 3090 — probabilmente dovuto a traffico di
  enumerazione/early-init prima dell'inizio del protocollo applicativo, non casuale).
- `EOM`: `0xfe` per i frame OUT, `0xfd` per i frame IN
- **checksum**: `NOT(somma di tutti i byte da `dir` fino alla fine del `contenuto`) & 0xFF`
  (complemento a uno della somma, non complemento a due). **Validato rigorosamente dal device**:
  un singolo bit alterato nel checksum (anche con seq/contenuto corretti) → nessuna risposta.
  Formula trovata leggendo il binario `nfcPro_wbw.exe` (~/wcopy_re/) con radare2:
  funzione `fcn.0040ef90` (chiama `fcn.00402ad0` → `hid_write`), verificata al 100% su tutti
  i 2802 pacchetti della cattura.
- **`contenuto`**: dentro c'è incapsulato un frame **PN532 standard**: `ff 00 00 00 LEN TFI PD...`
  dove `LEN` = numero byte di TFI+PD, `TFI`=`0xd4` (host→PN532) o `0xd5` (PN532→host), seguito dai
  comandi PN532 reali (es. `0x4a`=InListPassiveTarget, `0x40`=InDataExchange, `0x08`=WriteRegister,
  `0x06`=ReadRegister, `0x32`=RFConfiguration). I frame IN (device→host) non hanno il prefisso
  `ff 00 00 00 LEN`, il PN532-frame parte subito dopo l'header.
- Comandi MIFARE osservati: autenticazione con chiave default `FFFFFFFFFFFF` (formato InDataExchange
  Mifare-auth con UID esplicito: `60/61 BLOCK KEY(6) UID(4)`), letture blocco standard.

### Validato su hardware reale (Kali, `/dev/hidraw1`)
- **Replay byte-per-byte dell'intera cattura: 1401/1401 coppie OUT/IN corrispondono esattamente**
  (incluso l'intero ciclo di lettura PN532 con la stessa carta EBIP) — partendo da un device
  appena riconnesso (power-cycle pulito).
- **Comando costruito da zero con la formula di checksum**: dopo un replay fedele dell'handshake
  iniziale (i primi ~48 scambi), un `InListPassiveTarget` PN532 costruito interamente in Python
  (nessun byte copiato dalla cattura) è stato accettato dal device e ha restituito correttamente
  l'UID della carta. Conferma che la formula è generale, non solo "decorativa".
- Script di lavoro: `~/card_reader/replay.py` (replay fedele), `~/card_reader/nfc_tool2.py`
  (costruzione comando da zero + replay parziale dell'handshake).
- **Nota importante**: il device sembra richiedere che l'handshake iniziale (sequenza di comandi
  `68 xx`/`69 xx`/`62 01 06...`/`40 50 04 05...`) venga eseguito almeno una volta dopo il power-on
  prima di accettare comandi PN532 (`d4`/`d5`) come InListPassiveTarget — non testato se è
  strettamente necessario o se si può saltare direttamente a InListPassiveTarget su device vergine.
  Inoltre il device sembra NON tollerare bene pacchetti malformati/rifiutati in sequenza (richiesto
  power-cycle per recovery pulito durante i test) — da verificare se è necessario in uso normale.

### Script generico funzionante: `nfc_read.py`
Lettore Mifare Classic generico per il wCopy Smart Reader, **nessuna dipendenza da una cattura
specifica** — ogni comando (handshake, InListPassiveTarget, auth, read) è costruito da zero con
la formula di checksum decifrata. Funzionalità:
- `sync()`: trova il seq atteso dal device probando attorno al valore noto di boot (`0x0c12`),
  utile sia su device appena collegato sia se la sessione precedente non è stata chiusa in modo
  pulito (raggio di ricerca ±200).
- `init_handshake()`: replica le 4 query/config iniziali osservate nella cattura (`0x68`
  get-firmware-string, `0x69` get-serial-string, `0x62`/`0x40` comandi di init/config), con
  contenuti hardcoded (niente file esterni necessari).
- `read_card(key, sectors, key_type)`: InListPassiveTarget → per ogni settore, autentica
  (Key A/B, default `FFFFFFFFFFFF`) e legge i 4 blocchi.
- CLI: `python3 nfc_read.py [--key HEX12] [--key-type A|B] [--sectors 0-15]`

**Testato con successo** (2026-06-17) sulla carta EBIP catturata: UID `45:3E:39:51`, autenticati e
letti 64/64 blocchi su 16 settori con la chiave default. Dati identici a quanto osservato nella
cattura Windows originale (blocchi dati a zero, trailer di settore con access bits standard
`FF 07 80 69` — la carta del test sembra "vuota"/campione, non un problema dello script).

### Limiti noti / da approfondire
- Non testato se `init_handshake()` è strettamente necessario prima di `list_passive_target()` su
  un device davvero vergine (mai provato a saltarlo).
- Una sola chiave/tipo per tutti i settori passati a `read_card()` — se una carta usa chiavi
  diverse per settore servirebbe estendere la CLI per accettare una mappa settore→chiave.
- Nessun retry/resync automatico a metà lettura se un singolo comando va in timeout (interrompe
  semplicemente quel settore).

### Funzioni aggiunte dopo l'analisi della GUI ufficiale (via Wine, screenshot)
App ufficiale = "Super RFID Copier NS208" (NFC Copy v2023.03.14.01). Sezione "IC Card" (13.56MHz,
quella reverse-engineerata) con bottoni: Start decoding (DarkSide/nested attack), Card number,
Write card, Lock UFUID, Format card, Import dump, Save data. Sezione separata "ID Card" per
**125kHz** (EM4100/T5577?) — protocollo USB completamente diverso, mai catturato.

Implementati e testati live:
- `nfc_keycheck.py`: dictionary attack con chiavi default Mifare note (stile mfoc).
- `nfc_write_uid.py`: riscrive block 0 con nuovo UID (ricalcola BCC) — solo carte magic/CUID.
- `nfc_read.py --save FILE.json` + `nfc_write_dump.py`: backup/restore completo dump.
- `nfc_format.py`: azzera blocchi dati e ripristina trailer standard (`FFFFFFFFFFFF` + `FF0780`
  + GPB) per ogni settore, block 0 mai toccato.

### Non implementato: Lock UFUID
**Comando non noto** — non è un comando Mifare/PN532 standard, è un comando "backdoor" specifico
del chip della carta magic (UFUID), diverso per produttore. Non presente nella cattura
`pcap.lettura.ebip.pcapng` (verificato: solo i comandi già noti). Operazione **irreversibile**
(la carta perde la capacità di riscrivere l'UID). Serve una nuova cattura USBPcap dedicata di
quel pulsante specifico, su una carta sacrificabile, per decodificarlo — **non tentato**, in
pausa su richiesta dell'utente (2026-06-17).

### DarkSide/nested attack: bridge verso libnfc/mfoc (funzionante)
Invece di reimplementare l'attacco crittografico Crypto1 da zero, `pn532_bridge.py` traduce il
protocollo **PN532-su-UART standard** (quello che si aspetta il driver `pn532_uart` di libnfc)
nel nostro framing USB-HID, così possiamo usare direttamente `mfoc`/`mfcuk`/`nfc-list` (pacchetti
Kali: `libnfc-bin`, `libnfc-dev`, `mfoc`).

**Come funziona:**
- Una coppia di PTY virtuali creata con `socat` (`run_with_libnfc.sh` lo automatizza): un capo va
  a `libnfc` (`LIBNFC_DEFAULT_DEVICE=pn532_uart:<path>`), l'altro lo legge `pn532_bridge.py`.
- Il bridge fa il parsing dei frame PN532-su-UART standard (`00 00 ff LEN LCS TFI..PD DCS 00`),
  inoltra il TFI+PD al device reale via il nostro `Reader._pn532()`, e ricostruisce un frame
  PN532 genuino per la risposta — compresa la sintesi dell'ACK frame (`00 00 ff 00 ff 00`) che il
  protocollo UART richiede e che il nostro device non manda mai.
- **Importante**: il firmware del device aggiunge sempre un suffisso `90 00` non-standard a ogni
  risposta PN532 (notato fin dall'inizio) — il bridge lo rimuove prima di passarla a libnfc.
- **Comandi non supportati dal firmware del device, simulati in locale dal bridge** (non
  servono per le operazioni reali sulla carta, solo per l'handshake/cleanup di libnfc):
  `SAMConfiguration` (0x14) → risposta fissa `d5 15`; `InRelease` (0x52) → `d5 53 00`; `PowerDown`
  (0x16) → `d5 17 00`; `Diagnose`/communication-test (0x00, NumTst=0) → echo dinamico di
  NumTst+dati (formato esatto trovato leggendo `pn53x_check_communication()` nel sorgente di
  libnfc, https://github.com/nfc-tools/libnfc, file `libnfc/chips/pn53x.c`).
- Uso: `./run_with_libnfc.sh nfc-list` oppure `./run_with_libnfc.sh mfoc -O dump.mfd`.

**Testato con successo** (2026-06-17): `nfc-list` rileva correttamente la carta (UID, ATQA, SAK).
`mfoc` ha craccato/dumpato una carta intera (16/16 settori, formato `.mfd` standard a 1024 byte,
compatibile con tutto l'ecosistema Mifare — Proxmark, MCT, ecc.) attraverso il bridge.

**Limite onesto**: tutte le carte di test disponibili usano la chiave default `FFFFFFFFFFFF` su
ogni settore, quindi `mfoc` le risolve nella fase di dictionary attack — **il vero algoritmo
darkside/nested (per chiavi sconosciute) non è mai stato effettivamente esercitato**, solo
l'infrastruttura di trasporto è validata. Per testarlo davvero serve una carta con almeno un
settore a chiave non-default. `nfc-list` mostra anche errori ("Unexpected PN53x reply") durante
la fase di probe ISO14443B che fa per conto suo — irrilevante per `mfoc` (lavora solo su
ISO14443A) ma da tenere a mente se si usano altri tool libnfc più generici.

## Modalità 125kHz "ID Card" — analisi parziale (non risolta)

Il software ufficiale ha una sezione separata "ID Card" per tessere **125kHz** (EM4100/T5577?),
diversa dalla sezione "IC Card" 13.56MHz reverse-engineerata sopra. Protocollo USB mai catturato
fino a questo punto.

Ottenuta una prima cattura USBPcap da Windows di questa modalità
(`pcap.lettura.ebip.pcapng.125k.pcapng`, 286 pacchetti HID, ~74s), con i seguenti risultati:

- **Wrapper USB-HID identico al lato 13.56MHz**: formula di checksum, framing e contatore `seq`
  verificati al 100% su tutti i 286 pacchetti di questa cattura — non è un protocollo separato a
  livello di trasporto, solo il contenuto applicativo cambia.
- Identificato un nuovo comando custom **`0x65`** (argomento fisso a 10 byte
  `05 1e 48 e8 01 00 81 01 18 01`), inviato in loop stretto insieme al comando di init/config
  `0x40` già noto (stessi argomenti di `init_handshake()`) — questo loop è ciò che gira mentre la
  sezione "ID Card" del software ufficiale è in attesa/polling di un tag 125kHz.
- **Non risolto**: questa cattura specifica non mostra mai il rilevamento effettivo di un tag — la
  risposta a `0x65` (`05 31 00 53 56 11`) resta costante per tutta la durata della cattura, quindi
  il formato della risposta "tag presente" è ancora sconosciuto.
- Tentato il replay live dello stesso loop di poll `0x65`/`0x40` sull'hardware reale con un tag
  125kHz fisicamente appoggiato sul lettore (due tentativi, tag centrato/vicino) — nessuna risposta
  è mai differita dalla baseline idle. Quindi: o `0x65` non è il comando di trigger della lettura, o
  il tipo di tag non è compatibile con questo lettore, o il posizionamento sull'antenna è più
  delicato che sul 13.56MHz. Inconclusivo — **non è dimostrato che `0x65` sia il comando giusto**.
- Per questo test è stato scritto uno script di probe live (`nfc_id_card.py`, sottocomando
  `nfctool.py id-poll`), poi **rimosso su richiesta dell'utente** non avendo dato risultati — da
  non ricreare speculativamente; se si riprende questo lavoro, decidere prima se ritentare l'approccio
  di probe live oppure procedere direttamente a una nuova cattura Windows dedicata (più affidabile),
  catturando l'intero flusso "ID Card" → Read con il tag sul lettore da prima della pressione del
  bottone fino a una lettura confermata riuscita, idealmente con la GUI che mostra a schermo il dato
  letto per poter verificare la cattura contro un valore noto.

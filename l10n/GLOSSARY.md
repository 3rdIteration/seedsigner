# Fork translation glossary & rules

Shared decisions for filling the fork's translation overlays
(`l10n/fork/<locale>/messages.po`). Used by the `/translate-gaps` workflow.
The **upstream catalog for the locale is always the primary glossary** — match
its terminology exactly, even when a textbook translation would differ. This
file records decisions that upstream's catalogs don't settle.

## BIP39 / SLIP39 mnemonic words are NEVER translated

The seed words themselves (reading, backing up, entering, backup-test choices)
must always render exactly as the English wordlist words. The code guarantees
this — words are drawn directly (`SeedWordsScreen`), injected via `.format()`
after template translation (calc-final-word), or use
`ButtonOptionWithoutTranslation` (backup test) — so they never flow through
gettext. To keep it that way:

- Never add an overlay entry whose msgid exactly equals a BIP39/SLIP39 word
  (`fork_translations.py check` errors on this). Upstream's "change"/"fee"
  msgids are PSBT UI labels, not wordlist renderings — they're fine upstream
  but must not be duplicated into overlays.
- `tests/test_l10n_mnemonics.py` renders the word screens with a spy in place of `_` and
  fails if a word reaches it. Add any new screen that shows words.
- When touching seed/share word UI code, keep words out of `_()` and plain
  `ButtonOption` labels; use `ButtonOptionWithoutTranslation`.

## Never translate (all locales)

1. **Mis-extracted internal data keys** — these are GPG colon-format /
   dict-lookup keys that Babel's extractor caught by accident. Translating
   them is wrong; leave them out of every overlay (English fallback is a
   no-op): `fpr`, `uid`, `uiduidfpr`, `fprcaps`, `fingerprintseed_type`, `.`
2. **Brand / protocol names**: SeedSigner, SeedKeeper, Seedkeeper, Satochip,
   Keycard, Specter, Specter-DIY, BitBox02, Passport, TAPSIGNER, Electrum,
   LND, Diceware, SmartGPG, OpenGPG, GPG, NDEF, PCSC, NFC, PIN, PUK, RNG,
   BIP39/BIP38/BIP32/BIP85, SLIP39, xpub, xprv, WIF, PSBT, SeedQR,
   CompactSeedQR, EncryptedQR, QR.
3. **Universal tokens**: `Base64`, `Base85`, `Hex` (unless the locale's
   upstream catalog translates it), `microSD`, byte sizes (`64MB`, `4 KB`, …),
   bit counts (`128 bits` — translate only the "bits" word if upstream does).

## SLIP-39 "share"

Follow Trezor firmware's per-language convention (checked at
trezor-firmware `b235e018`):

| locale | term |
|--------|------|
| es | parte / partes |
| ca | part / parts (mirrors es; no Trezor ca) |
| cs | podíl / podíly |
| de | Share / Shares (Trezor de keeps English, capitalized noun) |
| el | μερίδιο / μερίδια (no Trezor el; natural Greek) |
| fr | fragment / fragments |
| pt_BR | share / shares (Trezor pt keeps English) |
| fa | سهم / سهم‌ها |
| hi | शेयर |
| hu | rész / részek |
| id | bagian |
| it | share (invariable) |
| ja | ｼｪｱ |
| ko | 조각 |
| nl | share / shares |
| no | del / deler |
| pl | udział / udziały |
| ru | доля / доли |
| sl | delež / deleži |
| sw | kipande / vipande |
| th | ส่วน |
| tr | pay / paylar |
| uk | частка / частки |
| vi | phần |
| zh_Hans_CN | 分片 |

The rows from fa down were chosen without checking Trezor; change one if a native speaker
or Trezor's own catalog disagrees.

For locales not listed: check Trezor first, else follow the pattern of the
closest sibling language and note the decision here.

## Per-locale conventions (from upstream catalogs)

- **es**: seed = *semilla*; passphrase = *Passphrase* (kept); fingerprint =
  *huella*; wallet = *billetera*; buttons in infinitive (*Cargar*, *Escanear*);
  sentences address the user as *tú*.
- **ca**: seed = *llavor*; passphrase = *Passphrase*; fingerprint = *empremta*;
  wallet = *bitlletera*; mixes infinitive and imperative like upstream.
- **cs**: seed = *seed* (kept, declined: *seedu*, *seedy*); passphrase =
  *bezpečnostní fráze*; fingerprint = *otisk*; wallet = *peněženka*.
- **de**: seed = *Seed* (kept); passphrase = *Passphrase*; fingerprint =
  *Fingerabdruck*; wallet = *Wallet* (kept); Tools = *Tools* (kept); informal
  *du*-form; verb-final button style (*Seed laden*, *… eingeben*).
- **el**: seed = *seed* (kept); passphrase = *συνθηματική φράση*; fingerprint =
  *αποτύπωμα*; wallet = *πορτοφόλι*; noun-style buttons (*Φόρτωση seed*).

- **ja**: katakana is *half-width* (ｼｰﾄﾞ, ｶｰﾄﾞ), as are 。、「」 (｡､｢｣).
- **th**: text only wraps at spaces, so put a space between phrases, at least every
  ~22 characters. `check_fit.py` reports an unbroken run as `WIDE`.

## Formatting rules

- `{}` / `{name}` placeholders verbatim, same count and names.
- Preserve `\n` counts and leading/trailing spaces exactly (icon-padded
  labels like `" New seed"` and value labels like `"Voltage: "`).
- Body copy ≤ ~120 chars over ≤ 2 lines; buttons/titles as short as English
  (240px screen, no horizontal scroll — see AGENTS.md).

## PSBT Safety settings (#477)

- **"Load descriptor"** follows each locale's upstream verb for "Load seed":
  pt_BR *Adicionar*, it *Importa*, ja *入力*, ko *불러오기*, zh *加载*, cs *Nahrát*;
  "descriptor" itself stays English wherever upstream keeps it (it, ja, ko, nl).
- **"Block" / "Warn" / "Off"** are setting values: verbs for Block/Warn, and
  "Off" uses upstream's word for "Disabled" where one exists.
- **"OP_RETURN Burn"**: keep `OP_RETURN` verbatim; "burn" uses the local
  crypto term for destroying coins (*quema*, *Burn* in de, *焼却*, *销毁*, …).
- The `PSBTMultisigKeyPathsView` texts must fit within ~3 body lines above two
  buttons: shorten the cosigner sentence before shortening the instruction.

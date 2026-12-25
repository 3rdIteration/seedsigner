# Passphrases with non-English characters

A passphrase can hold any characters, not only the ones on SeedSigner's keyboard. Wallets
don't all treat accents, emoji and other non-English characters the same way, though. A
passphrase that is read differently gives **a different, empty wallet, without any error**.
The fingerprint is how you notice.

## Entering them

| Method | How |
| --- | --- |
| **Passphrase QR** | Use a plain text (UTF-8) QR code. Characters such as `é` or `あ` are read as they are. |
| **SeedKeeper** | Save the passphrase to the card with the characters in it. They are read as they are. |
| **Keyboard** | Type the character's Unicode code, for example `\u00e9` for `é`, then choose **Convert to characters**. |

## `\u` codes: text or characters?

If a passphrase contains codes like `\u00e9`, SeedSigner asks what they mean:

- **Keep as text**: the passphrase is the six characters `\u00e9`. This is how other wallets
  read it.
- **Convert to characters**: the passphrase is `é`.

Each choice opens a different wallet. Aezeed seeds don't ask, because they can tell which
one is right. SLIP-39 seeds always keep the text.

## The fingerprint is wrong, or the funds are missing

Your funds haven't moved. The passphrase was most likely read differently from when the
wallet was created. Don't send anything to the new wallet, and keep your existing backups.

1. On the **Verify Passphrase** screen, go back. This clears the passphrase but keeps the seed.
2. Enter the passphrase again and make the other choice, if you were asked about `\u` codes.
3. Check the fingerprint again.

If it's still wrong, or you weren't asked:

- **Used SeedSigner before you were asked about codes?** Earlier versions of this fork always
  converted them, whether typed, scanned or loaded from a SeedKeeper. Choose **Convert to
  characters** to open that wallet.
- **Created the wallet with other software?** Compare the passphrase there character by
  character. Look for codes in place of characters, extra spaces, and upper or lower case.
- **Scanned more than one QR?** **Scan & Append Another** adds to the passphrase, so check the
  order, and that nothing was added twice.

Once you find the right combination, write down the fingerprint and how you entered the
passphrase, and keep that with your backup.

## Related

- [SeedKeeper](./seedkeeper.md)
- [Recovery](./recovery.md)

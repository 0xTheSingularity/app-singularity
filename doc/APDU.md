# Singularity app APDU protocol

Every command uses `CLA = 0xE0`. Integers are big-endian unless noted. A command that fails
returns no data and one of the [status words](#status-words).

| INS | Command | P1 | P2 |
|---|---|---|---|
| `0x03` | [GET_VERSION](#get_version) | `0x00` | `0x00` |
| `0x04` | [GET_APP_NAME](#get_app_name) | `0x00` | `0x00` |
| `0x05` | [GET_PUBKEY](#get_pubkey) | `0x00` silent, `0x01` show the address | `0x00` |
| `0x06` | [SIGN_TX](#sign_tx) | chunk index, from `0x00` | `0x80` more chunks follow, `0x00` last chunk |

## Derivation path

A path is one byte with its number of components, then each component as a `u32`.

The app accepts 2 to 5 components under `m/44'/501'`, and every component must be hardened,
as SLIP-10 requires for Ed25519: `m/44'/501'`, `m/44'/501'/a'`, `m/44'/501'/a'/c'` or deeper,
up to `m/44'/501'/a'/c'/i'`. Any other path returns `0xB00B`.

## GET_VERSION

Response: `major (1) || minor (1) || patch (1)`.

## GET_APP_NAME

Response: the ASCII text `Singularity`.

## GET_PUBKEY

Data: a derivation path and nothing else.

Response: the 32-byte Ed25519 public key in the encoding of RFC 8032, which is also the account
address. Wallets show it in base58.

With `P1 = 0x01` the device shows the address in base58 and returns it only after the user
confirms; a refusal returns `0x6985`.

## SIGN_TX

Data, split into chunks of at most 255 bytes: a derivation path, then the transaction message.

The message is the exact byte string a Singularity (ETO) transaction signs: a legacy or v0
message in the Solana wire format, at most 1167 bytes. The first chunk has `P1 = 0x00` and
each next chunk has the previous `P1` plus one; any other order returns `0xB007`. Every chunk
but the last has `P2 = 0x80`. Another command, or an error, drops the chunks received so far.

On the last chunk the device validates the whole message (`0xB005` if it is malformed) and
checks that the key of the path is one of its signers (`0xB00D` otherwise). It then shows:

- **every instruction in full**, when the message has at most 8 instructions and the app
  recognises each of them (below);
- otherwise, only if blind signing is enabled in the settings, a warning, then the SHA-256 of
  the message in base58 and the signer. With blind signing disabled the device says how to
  enable it and returns `0xB00C`.

The fee payer is shown whenever it is not the signing key.

**The device cannot tell Singularity from Solana.** Both chains use the same keys and message
format, and a message does not name its chain, so a transfer of SING is also a valid transfer of
SOL. Every review therefore starts with a `Network` field that says so, and native amounts are
in `SING or SOL`. The exception is a message shown in full that has a OneBook instruction: no
other chain has that program and Solana would refuse the whole message, so the field is left out
and amounts are in `SING`.

Response, after the user approves: the 64-byte Ed25519 signature of the message. A refusal
returns `0x6985`.

### Instructions shown in full

| Program | Instructions | Shown |
|---|---|---|
| System | Transfer (canonical 4-byte tag only) | Amount in SING or SOL (9 decimals), recipient, sender |
| System | AdvanceNonceAccount | Nonce account, nonce authority |
| Compute Budget | RequestHeapFrame, SetComputeUnitLimit, SetComputeUnitPrice, SetLoadedAccountsDataSizeLimit | The value |
| SPL Token, Token-2022 | TransferChecked with a single owner | Amount with the mint's decimals, mint, destination and source token accounts, owner |
| OneBook (`6qDkg8jZpfY2LT8y5PxjDoBS17zzFTW5XGCRn5jpdZ1y`) | Place, Cancel, Replace | Side, price in ticks, quantity in lots, time in force, post-only, order, account, command nonce, trader |
| OneBook | RegisterAuthority | Account, trader, binding |

An instruction is recognised only when its data length, account count and account flags are
exactly those its program accepts; OneBook frames must also pass the runtime's zero-field rules.
Accounts loaded from address lookup tables cannot be shown, so an instruction that uses one is
signed blind. OneBook Deposit and Withdraw, UTH and ETO's older one-byte System encoding are
not recognised.

## Status words

| SW | Meaning |
|---|---|
| `0x9000` | Success |
| `0x6901` | Not processed: the device is still showing the result of the previous review (about 3 seconds). Resend it |
| `0x6985` | Refused by the user |
| `0x6A86` | Wrong P1 or P2 |
| `0x6D00` | Unknown INS |
| `0x6E00` | Wrong CLA |
| `0x6E03` | Data length inconsistent with the derivation path |
| `0xB001` | An amount cannot be displayed |
| `0xB004` | Message too long |
| `0xB005` | Malformed message |
| `0xB006` | Hashing failed |
| `0xB007` | SIGN_TX chunk out of order |
| `0xB008` | Signing failed |
| `0xB009` | Key derivation failed |
| `0xB00A` | Version string unreadable |
| `0xB00B` | Derivation path not allowed |
| `0xB00C` | Blind signing needed but disabled |
| `0xB00D` | The key of the path does not sign the message |

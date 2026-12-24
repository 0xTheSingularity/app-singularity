# Singularity Ledger app

> **Development preview. Not audited; never use with real funds.** Ledger lists a device app in
> My Ledger only after a partner security audit.

A Ledger device app that signs Singularity (ETO) transactions and shows them in readable form:
SING and SPL token transfers, OneBook orders, and the durable-nonce and compute-budget
instructions that come with them. Anything else needs blind signing, which is off by default.
It runs on Nano S+, Nano X, Stax, Flex and Apex P.

ETO transactions use the Solana message format, so the app signs the exact message bytes with
Ed25519 under `m/44'/501'`. The wire protocol and what each instruction shows are in
[doc/APDU.md](doc/APDU.md).

**A transaction signed for Singularity can also be valid on Solana**, because both chains use the
same keys and message format and the device cannot tell them apart. The review says so. Do not
hold SOL or Solana tokens on a key that you use with this app.

## Layout

| Path | What it is |
|---|---|
| `parser/` | `eto-message`, a `no_std`, allocation-free parser of ETO messages and their instructions, shared with its host tests |
| `src/` | The device app: APDU loop, key derivation, review screens |
| `tests/` | Ragger functional tests on Speculos, with golden screenshots per device |
| `icons/`, `glyphs/` | The Singularity mark at each size the devices need |

## Build and test

Everything runs in Ledger's dev-tools image:

```sh
docker run --rm -it -v "$PWD":/app -w /app ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:latest
```

Inside it:

```sh
cargo ledger build nanosplus           # or nanox, stax, flex, apex_p
cargo ledger clippy nanosplus
cargo fmt --check

# Parser tests on the host. Run from outside the repository so that the device-only
# build-std setting of .cargo/config.toml does not apply.
(cd /tmp && cargo test --manifest-path /app/parser/Cargo.toml --target-dir /app/target/host)

# Functional tests on Speculos.
source /opt/venv/bin/activate && pip install -r tests/requirements.txt
pytest tests/ --tb=short -v --device nanosp     # or nanox, stax, flex, apex_p
```

`parser/tests/vectors.txt` is generated with solders, an independent implementation of the
Solana message format: `python3 parser/tests/gen_vectors.py > parser/tests/vectors.txt`.

## Install it on your device

The app is not in Ledger Live's catalog, so it is sideloaded. That works on Nano S+, Stax, Flex
and Apex P; **Nano X does not allow sideloading.** Use a test device or a test seed: the app is
not audited. During the install the device warns that the app is not genuine, which is expected
for any app that did not come from Ledger Live.

Before you start: unlock the device, stay on its dashboard, close Ledger Live, and on Linux
install Ledger's udev rules once:

```sh
wget -q -O - https://raw.githubusercontent.com/LedgerHQ/udev-rules/master/add_udev_rules.sh | sudo bash
```

With the `sing` CLI, one command downloads the installer for your computer from this
repository's latest GitHub release, checks it against the release's `SHA256SUMS`, and runs it:

```sh
sing ledger update          # install, or update to the latest release
sing ledger update --dev    # the development build of main (test devices only)
sing ledger uninstall
```

Without `sing`, download the installer from the release page and run it, as
[tools/sideload/README.md](tools/sideload/README.md) describes. From a checkout, after building:

```sh
pip install -r tools/sideload/requirements.txt
python3 tools/sideload/make_bundle.py target build/sideload/bundle
python3 tools/sideload/ledger_installer.py --bundle build/sideload/bundle
```

Then sign from the host with `sing --ledger …`, or from JavaScript with `@0xsingularity/ledger`.

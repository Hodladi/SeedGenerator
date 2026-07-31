# Bitcoin SeedGenerator

Offline BIP39 seed generation for single-sig and multi-sig Bitcoin wallets.
Terminal-based, dependency-free at runtime, and built so that the screen is
the only place a secret ever appears.

```
  ┌──────────────────────────────────────────────────────────────────────────┐
  │                          BITCOIN SEEDGENERATOR                           │
  │     offline BIP39 seed generation — nothing is ever written to disk      │
  └──────────────────────────────────────────────────────────────────────────┘
```

## Build

```bash
cargo build --release
```

The result is a single static-ish binary at `target/release/seedgen` with no
runtime dependencies beyond libc. Copy it to an airgapped machine and run it
there.

## Use

Run with no arguments for an interactive wizard:

```bash
./target/release/seedgen
```

Or drive it directly:

```bash
./target/release/seedgen --words 24 --entropy both --qr
```

```
OPTIONS:
    --words <12|24>          Mnemonic length                    [default: 24]
    --entropy <SOURCE>       os | dice | both                   [default: os]
    --network <NET>          mainnet | testnet | signet | regtest
    --script <TYPE>          native | nested | legacy | taproot  [default: native]
    --account <N>            BIP44 account index                [default: 0]
    --multisig <M-of-N>      Multisig quorum, e.g. 2-of-3
    --multisig-script <T>    native (P2WSH) | nested (P2SH-P2WSH)
    --generate-all           Generate every cosigner seed here (see warning)
    --passphrase             Prompt for a BIP39 passphrase (the '25th word')
    --import                 Derive from an existing mnemonic instead
    --qr                     Show QR codes for public data
    --no-verify              Skip the write-down verification step
```

## Entropy

| Mode | What it trusts | Rolls needed |
|---|---|---|
| `os` | The operating system CSPRNG | — |
| `dice` | Nothing but your own dice | 99 for 256-bit, 50 for 128-bit |
| `both` | Neither source alone | same as `dice` |

`dice` hashes the rolls as ASCII digits with SHA-256 — Coldcard's documented
convention, so the same rolls reproduce the same seed there and you can
verify this tool against a Coldcard (or against `echo -n "31415..." |
shasum -a 256` by hand).

One warning about cross-checking on iancoleman.io: its *dice* mode is *not*
the same construction — it remaps every rolled 6 to 0 before hashing, so the
same physical rolls give different words. That is a difference between the
two conventions, not a backdoor in either tool. To cross-check there, enter
the rolls in its **Base 10** mode instead.

The 99-roll count for 256-bit is Coldcard's convention and is honestly 255.9
bits (99 × log₂6), a shortfall of 0.09 bits — cryptographically meaningless,
noted here because this README does not round security numbers in its own
favour.

`both` XORs the dice output with the OS CSPRNG. The result stays
unpredictable unless **both** sources are compromised.

SHA-256 is used as an *extractor*, not a source. It spreads entropy evenly
but cannot create it, which is why the roll counts are enforced rather than
suggested.

## What it produces

For single-sig: the mnemonic, master fingerprint, derivation path, account
xpub (both canonical and SLIP-132 form), the first receive address, and
checksummed receive/change output descriptors.

For multi-sig: the same per cosigner, plus a `wsh(sortedmulti(...))`
descriptor for the combined wallet. `sortedmulti` is used deliberately —
plain `multi` is key-order dependent, and a cosigner who enters the xpubs in
a different order computes a different wallet.

The descriptor is not secret, but it **is** required. Seeds alone cannot
rebuild a multisig wallet. Store a copy alongside every cosigner's seed.

## Multisig: generate cosigners separately

The default multisig flow generates **one** seed on this machine and asks you
to paste the other cosigners' xpubs. That is the point of multisig: no single
machine, and no single moment, ever holds enough to spend.

`--generate-all` overrides this and creates every seed here. It exists
because it is sometimes genuinely what you want, but it reintroduces exactly
the single point of failure multisig is meant to remove. The tool warns and
requires explicit confirmation.

## Shamir backup (SLIP-39)

```bash
seedgen --shamir 3-of-5          # split the generated seed into 5 shares
seedgen --recover-shamir         # rebuild the seed from any 3 of them
```

`--shamir M-of-N` additionally splits the seed into `N` shares, any `M` of
which restore it. Fewer than `M` reveal **nothing** — not a prefix, not a
reduced search space, nothing. This is the property that makes it worth
using instead of the obvious alternative of cutting a seed phrase into
thirds, where each piece leaks a third of the secret and a would-be thief
with two pieces can brute-force the rest.

Shares are printed one at a time with the screen cleared between them, so no
single photograph of the terminal ever contains enough to reach the
threshold.

### The compatibility caveat, stated plainly

The shares back up the **BIP39 entropy**. Recover them here (or with any
SLIP-39 implementation, such as Trezor's `shamir-mnemonic`) and you get your
BIP39 words back, which any wallet accepts.

Restoring the shares *directly* into a Trezor gives you a **different
wallet**. This is not a bug in this tool — it is what the two standards
specify. SLIP-39 treats the recovered secret as the BIP32 seed directly,
while BIP39 first stretches its words through PBKDF2. The derivations
diverge. Recover to words first, then restore the words.

A BIP39 passphrase is **not** part of the shares. Someone who collects the
threshold still needs it — and so do you.

Three more properties worth knowing:

* Shares are generated with the **extendable-backup flag** (the modern
  default). SLIP-39 tools from before ~2023 — old Trezor firmware, old
  libraries — will reject them as checksum-invalid. Current tools, including
  Trezor's reference implementation, read them fine; recovery here accepts
  both extendable and non-extendable sets, including multi-group
  ("Super Shamir") sets from other tools.
* Recovery follows the spec exactly: it takes **exactly** the threshold
  number of shares, and rejects surplus ones rather than silently ignoring
  them. A recovery drill that "passes" while some shares on the table were
  never even validated is worse than one that fails.
* Share entry during recovery is hidden (no echo). Nothing secret is on
  screen until the recovered words themselves are revealed at the end.

## Watch-only export

```bash
seedgen --export ./mywallet --label mywallet
```

Writes several formats, because no single file imports everywhere:

| File | For |
|---|---|
| `*-descriptors.txt` | Output descriptors (BIP380), in both the separate receive/change pair and the newer multipath `<0;1>/*` form. Start here — Sparrow, Bitcoin Core, Nunchuk, Specter, Liana. |
| `*-coldcard.json` | Coldcard-style JSON. Sparrow, BlueWallet, Specter, Nunchuk. |
| `*-bitcoin-core.json` | Ready for `importdescriptors`. |
| `*-multisig.txt` | Cosigner config, Coldcard format (multisig only). Sparrow, Nunchuk, Specter, Coldcard. |
| `*.bsms` | BSMS / BIP-129 record (multisig only). The actual standard for multisig interchange; Nunchuk reads it natively. |
| `*-README.txt` | What each file is and how to import it. |

None of these can spend. They contain public keys only — see the guarantee
below. The master xpub that Coldcard puts at the top level of its export is
deliberately omitted, since it links every account and script type together
and no wallet needs it to watch one account.

## Using this with real wallets

This tool generates and backs up. It does not sign. Spending needs two more
pieces, and keeping them separate is the entire point:

* A **signer** holds the seed and never touches a network. It receives
  unsigned transactions (PSBTs) and returns signed ones.
* A **coordinator** runs on your everyday machine, holds only the watch-only
  export from here, shows your balance and builds the PSBTs.

The seed goes into the signer *by hand, on the signer's own keypad or
camera*. It must never be typed into the coordinator machine — not once, not
"just to check". A single exposure is permanent.

### Getting the seed into a signer

Every signer below accepts an externally generated BIP39 phrase; this is a
documented path, not a workaround.

| Signer | How the seed goes in | Stores the seed? | PSBT transport |
|---|---|---|---|
| **SeedSigner** | Type the words, or scan a SeedQR | **No — wiped on power-off** | Animated QR only |
| **Krux** | Type, QR, SD card, or scan a metal backup plate | **No** (optional encrypted export) | QR + microSD |
| **Coldcard Q** | Type on the physical keyboard | Yes, in secure elements | QR + microSD + NFC |
| **Coldcard Mk4** | Enter via the numeric keypad | Yes, in secure elements | microSD, NFC, virtual disk |
| **Sparrow, offline machine** | Paste into a software keystore | Yes, in an Argon2-encrypted file | File + QR |

The stateless signers pair unusually well with this tool. You generated the
seed here, so there is no reason for the signer to keep a copy — and a device
holding nothing cannot leak anything if it is stolen. The cost is retyping
the words each session.

If you use a **passphrase**, enter it on the signer every session too. It is
not stored in the seed words, and it is not in your Shamir shares.

### Setting up the coordinator

Point the coordinator at the export directory. Which file depends on the
wallet:

| Coordinator | Use this file | Roughly where |
|---|---|---|
| **Sparrow** | `*-descriptors.txt` | File → Import Wallet → Output Descriptor |
| **Sparrow** (multisig) | `*.bsms` or `*-multisig.txt` | File → Import Wallet → BSMS / Coldcard Multisig |
| **Nunchuk** | `*.bsms` | Its native multisig config format |
| **Specter Desktop** | `*-descriptors.txt` | Add wallet → import descriptor. Needs a Bitcoin Core node. |
| **Bitcoin Core** | `*-bitcoin-core.json` | `importdescriptors`, see below |
| **BlueWallet** | `*-coldcard.json`, or the `_pub` zpub inside it | Add wallet → Watch-only |
| **Electrum** | the `_pub` zpub from `*-coldcard.json` | Wallet → Standard → Use a master key |

For Bitcoin Core, create a genuinely watch-only wallet first — the `true`
arguments below are what disable private keys and mark it watch-only:

```bash
bitcoin-cli createwallet "mywallet" true true "" false true
bitcoin-cli -rpcwallet=mywallet importdescriptors "$(cat mywallet-bitcoin-core.json)"
```

### A note on Electrum

Electrum is capable and long-lived, but it is the worst fit here. It does not
read output descriptors, so you must feed it the `zpub` and pick the script
type yourself. It also does not generate BIP39 seeds and treats importing one
as a legacy compatibility path. It works, but Sparrow will cost you less
fiddling and fewer chances to select the wrong derivation.

### Verify before you fund

The export prints a first receive address, and so does the generator. After
importing, **check that your coordinator shows that same address.** If it
does not, something was transcribed wrong or a derivation path differs — stop
and find out what before sending any bitcoin.

Then do a full rehearsal with a small amount: receive, build a PSBT in the
coordinator, move it to the signer, sign, bring it back, broadcast. Confirm
the whole loop works *before* it matters. For multisig, rehearse recovery
with each cosigner subset you would actually rely on.

## Security model

### What the program guarantees

* **No secret ever reaches the filesystem.** By default the program writes
  nothing at all. `--export` writes watch-only files — descriptors, xpubs,
  fingerprints — and `src/export.rs` is the only module in the program that
  can write anything. Verify with `grep -rn "fs::\|File::" src/`: every hit is
  in that one file.

  The guarantee is structural rather than a promise. Everything `export.rs`
  writes is built from `KeyOrigin`, which holds public data only; the `Secret`
  type never appears in a signature there, so plumbing a seed into a file
  would take a deliberate type change. The test
  `export::tests::secrets_never_reach_an_export` generates a wallet, renders
  every export file, and fails the build if the seed, the passphrase, an
  `xprv`, or four consecutive mnemonic words appear in any of them.
* **No network.** No socket, HTTP, or DNS dependency is compiled in. Verify
  with `nm -u target/release/seedgen | grep -E "^_(socket|connect|getaddrinfo)"`
  — the result is empty.
* **No clipboard.**
* **No secrets in argv or environment.** Both are readable by other processes
  via `ps`, and argv lands in shell history. Seeds and passphrases are read
  from stdin only, with terminal echo disabled for passphrases.
* **Zeroization.** Every secret-bearing heap buffer — entropy, seed,
  mnemonic, passphrase, SLIP-39 share values and every intermediate in the
  Shamir math — lives in a `Zeroizing` container or a type with a zeroizing
  `Drop`, and is overwritten with zeroes rather than merely freed. Hidden
  input buffers are pre-sized so reallocation cannot strand partial copies.

  Two narrow, honest exceptions remain: BIP32 *chain codes* inside the
  `bitcoin` crate's key types expose no mutable access and cannot be wiped
  (the private key scalars themselves are explicitly erased), and stack
  copies that the compiler spills are outside any library's reach. Both are
  noted where they occur in the source.
* **No core dumps.** `RLIMIT_CORE` is set to zero at startup, so a crash
  cannot write process memory — seed included — to disk.
* **`panic = "abort"`,** and SIGINT/SIGTERM/SIGHUP/SIGQUIT/SIGABRT are
  caught by an async-signal-safe handler that wipes the screen and
  scrollback before exiting. Ctrl-C mid-ceremony does not leave a seed
  phrase, dice rolls or a Shamir share sitting in the terminal — and on
  macOS the SIGABRT path also exits before ReportCrash can write a register
  snapshot.
* **Memory locking.** `mlockall` is attempted so the kernel may not page
  secrets to swap. This commonly fails without privileges, which is why the
  program **reports** whether it succeeded instead of assuming it did.

You can verify the first two claims empirically by running the binary with
the OS denying both:

```bash
printf '(version 1)\n(allow default)\n(deny file-write*)\n(deny network*)\n' > deny.sb
sandbox-exec -f deny.sb ./target/release/seedgen --words 12
```

It completes normally — generation, Shamir splitting and all. A tool that
secretly wrote a file would not. Add `--export ./out` under the same sandbox
and it fails loudly at the write, which is the point: the only writes it
performs are the ones you asked for.

### Running on macOS

macOS behaves differently enough from Linux in three places that the
program's own preflight report can look alarming when it is fine, and look
fine when it is not. All of the following was verified on Apple Silicon
(macOS 25.x), not taken from documentation.

**`Memory lock  NOT ACTIVE` is expected here.** `mlockall` needs privileges,
and macOS's implementation is limited regardless. What actually protects you
is further up the stack: macOS *compresses* memory before it swaps, and
compressed pages stay in RAM. Check what your machine is really doing:

```bash
sysctl vm.swapusage
```

On a Mac with headroom this typically reads `total = 0.00M`, meaning nothing
has been paged out at all — and macOS marks swap `(encrypted)` when it does
exist. That makes the failed lock much less dangerous than the warning
implies. It is still not a guarantee: memory pressure can create swap at any
moment, and "encrypted" protects the file at rest, not a running system.

**`Core dumps  disabled` does not cover macOS crash reports.** The program
sets `RLIMIT_CORE` to zero, which stops a core file. macOS's `ReportCrash`
daemon is a separate mechanism and is *not* affected by that limit. Since
this binary is built with `panic = "abort"`, any panic aborts the process and
macOS writes a `.ips` report to:

```
~/Library/Logs/DiagnosticReports/
```

Tested directly, with a program that zeroes `RLIMIT_CORE` and then aborts
while holding a known string in memory: the report **was** created, and it
captured the CPU register state and instruction bytes — but the string in
memory did **not** appear in it. So these reports are not memory dumps. The
residual risk is narrow: a register could hold a fragment of a secret at the
instant of a crash. If the program ever aborts on you during a real
generation, delete the report and regenerate the seed rather than reasoning
about what a register might have held.

**Your terminal may be writing the seed to disk.** This is the macOS-specific
trap that catches people, and no amount of care inside the program can
prevent it:

* **iTerm2** can log sessions to a file automatically, and its "instant
  replay" keeps scrollback beyond what is visible. Check
  Preferences → Profiles → Session → Logging before you start.
* **Terminal.app** participates in macOS Resume: window contents can be
  persisted to `~/Library/Saved Application State/` and restored after a
  reboot. Disable "Close windows when quitting an application", or quit with
  ⌥⌘Q.
* Shell history is not a concern here — the program never accepts secrets as
  arguments — but scrollback is a different mechanism, and it captures
  everything the program prints, seed words included.

After a real run, `clear` is not enough. Close the window, and clear the
scrollback buffer explicitly (⌘K in both Terminal.app and iTerm2).

**Build notes.** The Homebrew `rust` formula works; so does `rustup`. Either
produces a native `arm64` binary on Apple Silicon. Because you build it
yourself, Gatekeeper and quarantine never enter the picture — there is no
downloaded binary to notarize or approve.

**What this adds up to.** Running here is entirely reasonable to learn the
flow, to work on testnet, or to verify an existing backup. For a seed that
will hold meaningful funds, the sensible move is still an amnesiac live USB:
it makes the memory-lock question, the crash-report question and the
scrollback question all disappear at once, rather than being three separate
things you have to remember to check.

### What no software can guarantee

This is the honest part, and it matters more than the list above.

* **Swap and hibernation.** If `mlockall` fails — it usually does without
  root — the OS may page memory to disk. Use a machine with swap disabled.
  On macOS the picture is more specific than this; see *Running on macOS*
  above.
* **A compromised OS.** A keylogger, a screen recorder, or a backdoored
  compiler defeats everything here. This is why the standard practice is an
  amnesiac live USB (Tails) on hardware that never returns to a network.
* **The terminal.** Scrollback is cleared on exit, but a terminal emulator
  that logs sessions to a file, or a multiplexer with its own buffer, is
  outside this program's reach. Close the terminal afterwards. iTerm2 and
  Terminal.app both have ways of persisting it — see *Running on macOS*.
* **The room.** Cameras, windows, and shoulders.
* **Cold-boot attacks** on RAM that is still powered.

**Nothing is 100% secure.** A tool that claims otherwise is lying to you. The
guarantees above are real and verifiable; the limitations above are also real
and are not fixable in software. For meaningful amounts, use dedicated
hardware from a vendor whose supply chain you have reason to trust, and treat
this as a way to understand and verify what that hardware does.

## Verifying a backup

```bash
seedgen --import
```

Type the words back in and check that the fingerprint and first address
match what was shown at generation time. This catches a mis-transcribed seed
while it still costs nothing to fix.

Words are entered **one at a time**, and each is checked against the
wordlist as you type it — so a misspelling is caught at the word that caused
it, rather than surfacing as a checksum failure once all 24 are in with no
clue which one was wrong. Input stays hidden throughout.

Three shortcuts:

* **Four letters are enough.** `aban` resolves to `abandon`. BIP39's English
  list is built so the first four letters identify a word uniquely — the
  same property that lets metal backup plates stamp only four letters. The
  test suite asserts this across all 2048 words rather than trusting it.
* **`back`** un-enters the previous word, so a mistake costs one line, not a
  restart.
* **Pasting the whole phrase** on one line still works; the prompt takes as
  many words as it is given.

### If you use a passphrase, say so

`--import` asks whether the wallet uses a BIP39 passphrase before it asks
for any words. Answer honestly: deriving without a passphrase the wallet
actually uses produces a **completely different wallet**, and nothing about
the result looks wrong — you would simply see a fingerprint and address that
do not match your records, and conclude your backup was bad.

This is why the question is asked rather than left to a flag you might
forget. `--passphrase` still works if you prefer to state it up front.

## Correctness

```bash
cargo test
```

The suite includes known-answer tests against the official BIP39 and BIP84
reference vectors, plus BIP380 descriptor checksums, SLIP-132 round-trips,
and `sortedmulti` order-independence.

The SLIP-39 implementation is written from the specification rather than
pulled from a crate — the one crate available is GPL-3.0, which would force
the licence of this binary, and sat at 0.1.1 in an apparently dormant
repository. Hand-rolled cryptography deserves proportionate suspicion, so it
is checked two ways:

* **All 45 official reference vectors** from `trezor/python-shamir-mnemonic`
  run in `slip39::tests::official_reference_vectors`. They cover multi-group
  splits, non-zero iteration exponents, and roughly twenty corruption cases
  that must be *rejected* rather than silently mis-recovered.
* **Interoperability in the other direction** was confirmed by hand: shares
  produced by this tool were fed to Trezor's reference implementation, which
  recovered the identical entropy.

Passing vectors proves this tool reads the standard. Trezor reading its
output proves it writes the standard. Both matter — a backup you can only
restore with the tool that made it is a worse backup.

# Threat Model

Deliberate decisions, what has been closed, and accepted gaps. The README's
"Limits and planned fixes" table pairs each gap with its fix; this file keeps
the reasoning.

## Decided

- **Asymmetric keypair, not a symmetric secret.** The owner keeps the public
  key indefinitely and uses it for ongoing evidence encryption, which is safe
  because encrypting to a public key needs no secret. The private key is
  Shamir-split k-of-n among guardians through Orizu (3-of-3 in older setups)
  and never retained by the owner. The owner needs a working key for routine
  use, but Orizu's guarantee that the owner alone can never decrypt had to
  survive that need.
- **Aegis anchors first, Sentinel encrypts second.** Capture evidence, let
  Aegis hash, log and anchor the original file, then encrypt that same file.
  Aegis's proof of existence and integrity then stands independently of
  anything Sentinel does.
- **The age format, not a format of our own.** Sealed files are age files:
  audited, implemented independently elsewhere, encrypted in authenticated
  64 KiB chunks (constant memory, with truncation, reordering and tampering
  detected), and openable with the standard `age` tool if Sentinel is ever
  unavailable. The header carries only an ephemeral key, so a sealed file does
  not reveal the owner's public key and files are not linkable to one owner.
  This replaced the first design, which embedded the public key in each file
  and needed the whole file in memory. Those older files are still readable.
- **No output until verified.** `decrypt` writes to a temporary file and moves
  it into place only after the whole file has authenticated, so a wrong key or
  a tampered or truncated file never leaves partial plaintext at the output
  path or overwrites an existing file.
- **`verify` uses Aegis's code and fails closed.** It calls Aegis's public
  verify package rather than reimplementing OpenTimestamps parsing, and it
  never reports success for an anchor status it does not recognise. Exit codes:
  0 proven, 1 failed or could not run, 3 content matches but the anchor is
  pending or absent. Pending is 3 so that `verify && release` proceeds only on
  proven evidence; changing that is a one-line decision if you want otherwise.

## Closed since the first draft

- **Cross-checking against Aegis** is built: `sentinel verify` checks the
  content hash and the Bitcoin anchor status.
- **Moving the key between tools** no longer needs a terminal or clipboard:
  `orizu-guardian recover` pipes into `sentinel decrypt -`.
- **Large files.** Evidence is streamed, so size is limited by disk, not memory.

## Open gaps (details and planned fixes are in the README)

- **Early release.** Sentinel cannot tell whether a key was released
  legitimately; any k guardians can decrypt at any time until Orizu's delayed
  release exists.
- **Aegis records are not part of the release.** Verifying needs the Aegis
  evidence and anchor directories, which nothing hands to guardians.
- **Aegis dependency.** Sentinel pins an untagged Aegis commit, and anchor
  confirmation needs network access to a public block-data source.
- **Plaintext fragments after a crash.** A killed `decrypt` can leave a
  `.sentinel-*.tmp` file with the plaintext decrypted so far. The next run
  that writes into the same directory removes such files once they have gone
  an hour without a write, but until then they sit on disk, and a different
  output directory is never cleaned.
- **No encryptor authentication.** age lets anyone holding the public key
  create a valid sealed file. Only `verify` against Aegis exposes planted
  content.
- **Key handling.** The argument form of `decrypt` is visible in `ps` and
  stays in shell history; Sentinel now warns when it is used. `age-identity >
  key.txt` puts the key on disk by design.
- **No migration tooling.** Rotation (in Orizu) does not re-encrypt evidence,
  and Sentinel has no bulk re-encrypt command.

# Sentinel

The connective piece between [Aegis](https://github.com/xbuyan/aegis) and
[Orizu](https://github.com/xbuyan/Orizu): it encrypts evidence at rest to an
owner's public key, opens it only once guardians have rebuilt the matching
private key through Orizu, and then checks the opened file against what
Aegis anchored to Bitcoin.

Fourth project in a sequential security roadmap:
Kinga → Aegis → Orizu → Sentinel → Deni → Msafiri.

## What this closes

Aegis proves evidence is real: a file's hash, timestamped to Bitcoin, so
tampering or backdating is detectable. It never encrypts evidence at rest,
which has been a documented deferral since Aegis's own threat model.
Sentinel wraps confidentiality around that proof without replacing it.

Orizu lets k of n guardians, never the owner alone, rebuild a private key
when the owner stops proving they are alive. Sentinel is what that key opens.

## Status

Experimental and not independently audited. Built and tested: streaming
encryption in the [age](https://age-encryption.org) format, decryption of
both age files and the older JSON files, atomic output, an `age-identity`
helper, and `verify` against Aegis with a Bitcoin anchor check. Gaps are
listed with their planned fixes under "Limits and planned fixes".

## Commands

```
sentinel encrypt <evidence-file> <pubkey-file> <output-file>
sentinel decrypt <sealed-file> <private-key-base64-or-dash> <output-file>
sentinel age-identity <private-key-base64-or-dash>
sentinel verify <file> <aegis-evidence-dir> <aegis-anchor-dir>
```

Requires Go 1.26.8 or newer to build: `go build ./cmd/sentinel`.

### Encrypt

`<pubkey-file>` is the JSON file Orizu writes at `~/.orizu/evidence-pubkey.json`
(`{"pub_key": "<base64, 32 bytes>"}`). Orizu's Curve25519 key is used directly
as an age X25519 key. Encryption needs no secret, so run it whenever evidence
is captured. Let Aegis hash, log and anchor the original file first.

The file is encrypted in 64 KiB authenticated chunks, so memory use stays
constant: about 12 MB peak was measured on a 400 MB file, and the ciphertext
is about 0.02% larger. The sealed file holds only an ephemeral key, not the
owner's public key. `encrypt` refuses to write onto the evidence file itself.

### Decrypt

The recommended form pipes the key straight from Orizu, so it never appears in
a command line or shell history:

```
orizu-guardian recover a.json b.json | sentinel decrypt evidence.sealed - evidence.out
```

`decrypt` detects the format by its header, so it also opens the JSON files
written by earlier Sentinel versions. Output goes to a temporary file in the
output directory and is renamed into place only after the whole file has been
verified. A wrong key, a tampered file or a truncated file leaves no output
and never touches an existing file at the output path. If an earlier run was killed and left a `.sentinel-*.tmp` file in that directory, the next run removes it once it has sat unwritten for an hour.

### Opening evidence without Sentinel

Sealed files are ordinary age files, so the standard `age` tool opens them if
Sentinel is unavailable. `age-identity` converts the recovered key into the
string `age` wants:

```
orizu-guardian recover a.json b.json | sentinel age-identity - > key.txt
age -d -i key.txt -o evidence.out evidence.sealed
```

That puts the key in `key.txt`, so delete it afterwards. Interoperability was
tested in both directions against a separately built `age` 1.1.1, with keys
generated outside Go.

### Verify

`verify` hashes the file, finds the matching Aegis evidence record, and asks
Aegis's own public `verify` package whether the Bitcoin anchor is confirmed.
It does not reimplement Aegis's proof checking.

| Exit code | Meaning |
| --- | --- |
| 0 | Proven: content matches an Aegis record and the Bitcoin anchor is confirmed. |
| 1 | Failed: no matching record, an invalid anchor, an unknown status, or the check could not run (unreadable file, store or network). |
| 3 | Content matches, but the anchor is pending or was never submitted, so the timestamp is not yet proven. |

Code 2 is skipped on purpose because it conventionally means a usage error.
Pending is 3 rather than 0 so that `sentinel verify ... && release` only
proceeds on proven evidence.

### Compatibility

Older Sentinel builds cannot read the age files, so guardians need a current
build or plain `age`. Evidence sealed by earlier versions is still readable.

## Limits and planned fixes

Every gap known today, paired with its fix. "Planned" means decided;
"Proposed" means a fix is outlined here but not yet decided or built.

| Gap | Why it matters | Fix |
| --- | --- | --- |
| Release is only as controlled as Orizu. Any k guardians can rebuild the key and decrypt at any moment, with no delay or owner veto. | Colluding or coerced guardians can open evidence while the owner is alive. | **Planned:** Orizu's delayed release that the owner or an alternate can veto. A design document comes first. |
| Aegis records do not travel with the key. `verify` needs the Aegis evidence and anchor directories, and nothing backs them up or hands them to guardians. | Guardians can decrypt evidence but may be unable to prove it matches what Aegis anchored. | **Proposed:** define a release bundle (sealed files, Aegis records and a manifest) as part of the delayed-release design. |
| `verify` depends on an untagged Aegis commit (pinned at `08d8cdb`) and needs network access to confirm a Bitcoin anchor. | An offline machine gets exit code 1, the same as a real failure, and only the printed error tells them apart. | **Proposed:** Aegis publishes a tagged release that Sentinel pins, and the offline case gets its own message. |
| A killed process or power loss during `decrypt` leaves a `.sentinel-*.tmp` file in the output directory holding the plaintext decrypted so far. | The next `encrypt` or `decrypt` that writes into the same directory deletes such files once they have not been written to for an hour (and says so), but until then the plaintext sits on disk, and a different output directory is never cleaned. | Mitigated by that cleanup. For the rest, decrypt onto an encrypted volume. |
| age does not authenticate who encrypted a file, and the public key is deliberately public. | Anyone with the public key can create a valid sealed file, for example to plant fake evidence in the store. | `verify` against Aegis catches content Aegis never anchored. **Proposed:** sign sealed files, or bind each to its Aegis hash in a manifest. |
| Key handling. The key can still be given as a command-line argument, which other users on the machine can see with `ps` and which your shell keeps in its history. `age-identity > key.txt` writes the key to disk. | The recommended pipe avoids both, but nothing enforces it. | Sentinel now prints a warning when the key is passed as an argument. Writing `key.txt` is by design: delete it afterwards. |
| No migration tooling. Old sealed files still hold the whole file in memory when read, and Orizu's `rotate` does not re-encrypt evidence. | Moving evidence to a new key or the age format is manual: decrypt, then encrypt again. | **Proposed:** a `sentinel reencrypt` command and a documented migration procedure. |
| File sizes are visible (ciphertext is about the plaintext size) and the name of the sealed file is whatever you choose. | A sealed file reveals roughly how big the evidence is. | None planned. Padding would cost space and is not worth it for now. |
| Windows does not enforce Unix permission bits, so decrypted output is an ordinary file there. | Protection depends on your profile permissions and disk encryption. | None in code. Use an encrypted disk. |

See [THREAT_MODEL.md](THREAT_MODEL.md) for the reasoning behind each choice.

## Development

```
go vet ./...
go test ./...
```

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.

## License

MIT

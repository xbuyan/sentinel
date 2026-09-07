# Sentinel

The connective piece between [Aegis](https://github.com/xbuyan/aegis) and
[Orizu](https://github.com/xbuyan/Orizu): encrypts evidence at rest to an
owner's public key, and decrypts it only once guardians have reconstructed
the matching private key through Orizu's dead-man's-switch recovery
ceremony.

Fourth project in a sequential security infrastructure roadmap:
Kinga → Aegis → Orizu → Sentinel → Deni → Msafiri.

## What this closes

Aegis proves evidence is real — a file's hash, timestamped to Bitcoin, so
tampering or backdating is detectable. It has never encrypted evidence at
rest; that's been a documented, deliberate deferral since Aegis's own
THREAT_MODEL.md. Sentinel doesn't replace Aegis's proof — it wraps
confidentiality around it.

Orizu proves the owner is gone or under duress, and lets three guardians
— never fewer, never the owner alone — reconstruct a private key.

Sentinel is what that key actually unlocks.

## How it works

1. Capture evidence. Let Aegis hash, log, and anchor the **original**
   file first — its existence and integrity stay provable independently
   of anything Sentinel does.
2. `sentinel encrypt <evidence-file> <pubkey-file> <output-file>` —
   encrypts that same file to the owner's public key (from Orizu's
   `orizu distribute` step). No secret material needed; safe to run any
   time.
3. If the switch ever fires and guardians reconstruct the private key via
   `orizu-guardian recover`, `sentinel decrypt <sealed-file>
   <private-key-base64> <output-file>` opens it.

The keypair is asymmetric by design: the owner keeps the public key
indefinitely for ongoing encryption, but never holds the private key at
all — only guardians acting together can ever decrypt.

## Status

Core encrypt/decrypt built and tested. Not yet built: automated
cross-verification against Aegis's own anchored hash after decryption
(currently a manual recommendation printed by `sentinel decrypt`).

## License

MIT


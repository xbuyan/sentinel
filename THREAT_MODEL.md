# Threat Model

## Decided

- **Asymmetric keypair, not a symmetric secret.** The owner keeps the
  public key indefinitely and uses it for ongoing evidence encryption —
  safe, since sealed-box encryption to a public key requires no secret.
  The private key is Shamir-split 3-of-3 among guardians via Orizu and
  never retained by the owner at all. This resolves a real conflict: the
  owner needs a working key for routine, ongoing use, but Orizu's core
  guarantee — the owner alone can never decrypt or release evidence,
  only guardians acting together — had to survive that need intact.
- **Aegis anchors first, Sentinel encrypts second.** The intended order
  is: capture evidence, let Aegis hash/log/anchor the original file, then
  encrypt that same file with Sentinel. This means Aegis's proof of
  existence and integrity is established independently of anything
  Sentinel does — if Sentinel's encryption were ever broken or bypassed,
  Aegis's anchoring is unaffected, and vice versa.
- **Self-contained sealed files.** The public key used to encrypt a given
  file is embedded in that file's own JSON envelope, not tracked
  separately. It's non-secret, so this adds no exposure, and it removes
  an entire class of "which key encrypted which file" bookkeeping errors.

## Accepted gaps (deliberate deferrals)

- **No automated cross-check against Aegis's anchored hash.**
  `sentinel decrypt` prints a recommendation to manually re-hash the
  output and compare it against Aegis's log, but does not do this
  automatically. Until this is built, decrypted evidence is not
  automatically proven to match what Aegis anchored — that verification
  is currently a manual step a human must remember to do.
- **No deep Aegis integration.** Sentinel operates on any file path; it
  does not read Aegis's internal/log or internal/evidence formats
  directly, know about Aegis's Evidence.Store, or query Aegis's log for
  a given file's anchored hash automatically. The two systems are
  currently only loosely coupled by convention (encrypt the same file
  Aegis already anchored), not by code.
- **Private key handling after recovery is manual.** `orizu-guardian
  recover` prints the reconstructed private key to a terminal (itself a
  documented Orizu gap — see Orizu's THREAT_MODEL.md), and that printed
  value must be manually passed to `sentinel decrypt`. No pipeline exists
  to move the key from one tool to the other without it touching a
  terminal or clipboard in between.
- **No key rotation.** If the owner's keypair needs to change (e.g.
  suspected compromise of the public key's integrity, though it being
  public limits what that would even mean), there is no built-in process
  for generating a new keypair and re-encrypting existing evidence, or
  for guardians to safely discard an old private-key share.


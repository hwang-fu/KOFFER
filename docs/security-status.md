# Security status

This document states what KOFFER's software provides today, and -- just as importantly -- what it does not yet provide. It is a status snapshot, not a security guarantee. The project is at an early stage: the software crates (the cryptography and the wire protocol) are built and tested, while the hardware device and its firmware are later work. Treat this as a reference and portfolio implementation, not a certified security product.

For how the pieces fit together, see [architecture.md](architecture.md).

## What is implemented today

### Post-quantum cryptographic primitives

- Signatures: ML-DSA-65 and ML-DSA-87 (lattice-based), and an HSS/LMS backend (hash-based).
- Key encapsulation: ML-KEM-768 and ML-KEM-1024, and the hybrid combinations X25519 + ML-KEM-768 / -1024. "Key encapsulation" is the step that agrees a fresh shared secret with the holder of a public key.
- Symmetric: AES-256-GCM and ChaCha20-Poly1305 authenticated encryption, and HKDF (with SHA-256 or SHA-384) key derivation.
- These wrap vetted implementations behind small backend interfaces, rather than being new from-scratch cryptography.

Correctness is anchored to published, standard test vectors: CAVP (AES-256-GCM), RFC 8439 (ChaCha20-Poly1305), RFC 5869 (HKDF), RFC 8554 (LMS), and Wycheproof (ML-KEM and ML-DSA), plus frozen self-consistency vectors for the hybrid KEM and the seal flow.

### Independent cross-checking

The `koffer-conformance` crate runs the production backend against independent reference implementations and asserts that they agree on the same inputs, over both the fixed vectors and randomized property-test inputs. The references are liboqs, the formally-verified `mlkem-native` C implementation, and the Cisco `hash-sigs` C implementation. This guards against a defect that our own tests and a single upstream library might share.

### Secret hygiene

- The secret value types -- the signing key, the KEM decapsulation key, the AEAD key, and the derived shared secret -- overwrite their bytes when dropped (zeroization), so secret material does not linger in freed memory.
- The same secret types redact their debug output: printing one shows only its type name, never the secret bytes.
- Secrets compare in constant time. Equality on the underlying byte buffer routes through a constant-time comparison, so checking two keys or two shared secrets for equality does not leak their contents through timing.

### Constant-time behavior

- Secret comparison is constant-time, as above.
- ML-KEM decapsulation has an empirical constant-time check: a dudect-style fixed-versus-random timing test, run as an example harness. It includes a deliberate "leak canary" -- a function whose timing does depend on a secret -- to prove the test can actually detect a leak, so a clean result is meaningful. This is best-effort empirical evidence within the measured budget, not a proof.
- Scope limit: the constant-time behavior of the cryptographic operations themselves (for example, the internals of ML-KEM decapsulation) is the responsibility of the wrapped backend. This project defines the interfaces and value types, keeps secret comparison constant-time, and checks the decapsulation path empirically; it does not re-implement the primitives.

### Input validation on the wire

- Every parsed wire type validates its structure and rejects bad input with a typed error instead of panicking: CBOR shapes must be definite-length, field counts and byte lengths are checked exactly, text is restricted to printable 7-bit ASCII, and manifest labels must be strictly ascending on decode.
- Key, signature, and ciphertext byte inputs are length-checked when they are constructed.
- Parsing borrows the input (zero-copy) and is heap-free in the `no_std` firmware crates, so a hostile message cannot force an allocation.

### Integrity of updates

- A firmware-update manifest is signed as a `COSE_Sign1` and binds the image by its digest, so any change to the manifest or the image is detected at verification.
- A sealed payload carries an authentication tag; any tampering with the ciphertext, nonce, or key-encapsulation material makes decryption fail.

## Threat model (brief)

At this stage the software layer is designed to defend against:

- A tampered firmware update. A modified manifest fails signature verification; a modified sealed image fails its authentication tag.
- A malformed or hostile message on the wire. The parser checks structure, lengths, text, and label ordering, and rejects bad input with an error rather than crashing or behaving unpredictably.
- A future quantum adversary. Signatures and key encapsulation use post-quantum algorithms. The KEM is hybrid, so a later break of either the classical half (X25519) or the post-quantum half (ML-KEM) alone does not expose the key. This also covers "harvest now, decrypt later" for a sealed payload recorded today.
- A timing side-channel on secret comparison and on ML-KEM decapsulation, to the extent covered above.

Explicitly outside the threat model at this stage:

- Physical attacks on the device: fault injection, power or electromagnetic analysis, and invasive attacks.
- A compromised host operating system. The host that drives the device is trusted in the current model.
- Denial of service.

## What is not yet covered

These are known gaps, stated plainly so the status is not overclaimed:

- The hardware root of trust itself -- the physical device -- is not built yet. Everything here runs in software on a host.
- The secure channel between host and device is not implemented. The `Handshake` message is a placeholder; there is no channel encryption or authentication yet.
- The firmware secure-boot path -- verifying and booting an installed image on real hardware -- is later work.
- On-device key storage and persistence is not built. This includes the LMS one-time-key state. LMS is a stateful signature scheme: each one-time key must be used exactly once, and reusing one is catastrophic. The backend surfaces the advancing state through a persist callback, but the durable, fail-safe storage that would guarantee no reuse on a real device does not exist yet.
- A real hardware entropy source (a true random number generator) is not present. Tests use a deterministic RNG for reproducibility; the device would draw from a hardware source instead.
- Side-channel hardening beyond constant-time secret comparison and the empirically-checked decapsulation path. There are no power-analysis or fault-injection countermeasures.

## Summary

The cryptographic core and the wire protocol are implemented and tested to a high bar: standard vectors, independent differential cross-checks, secret zeroization and redaction, constant-time secret comparison, and strict input validation. The hardware device, the secure channel, secure boot, on-device key and LMS-state storage, and a hardware entropy source are not yet built. Read this repository as a software reference implementation, not a finished, certified product.

# Architecture

KOFFER is a post-quantum hardware root of trust and security module. This document explains how the source workspace is organized, how the crates fit together, and the main design ideas: the crypto-agility seam, the two algorithm profiles, and the wire formats. For a runnable, step-by-step walkthrough of the whole flow, see [demo.md](demo.md). Technical terms are defined in plain words the first time they appear.

## Workspace layout

The workspace is a set of Rust crates (a crate is one Rust package). They fall into three groups by where they run.

**Firmware crates.** These are `no_std` (they do not use the standard library or a heap by default), so they can build for the embedded target, an ARM Cortex-M33 microcontroller.

| Crate | Folder | Role |
|---|---|---|
| `koffer-common` | `crates/common` | Foundation primitives shared by the others. The main type is `Bytes<MAX>`, a fixed-capacity byte buffer that never allocates and compares in constant time. |
| `koffer-wire` | `crates/wire` | The protocol layer: the wire formats (CBOR, COSE, the SUIT manifest), the host/device message types, and the byte framing. It moves bytes and algorithm identifiers; it does no cryptography itself. |
| `koffer-cryptography` | `crates/cryptography` | The post-quantum cryptographic primitives and the crypto-agility traits. It wraps vetted implementations behind a small set of backend interfaces. |

**Host-only crates.** These run on a normal computer and are never part of the firmware image.

| Crate | Folder | Role |
|---|---|---|
| `koffer-conformance` | `crates/conformance` | Differential tests: it runs the production backend against independent reference implementations (liboqs, and formally-verified C) and checks that they agree. |
| `koffer-demonstration` | `crates/demonstration` | An end-to-end software demo that wires `koffer-wire` and `koffer-cryptography` together and runs the whole sign-and-seal flow in both profiles. |

**Support crates.** These are used only while building or testing, and are never shipped.

| Crate | Folder | Role |
|---|---|---|
| `koffer-derive` | `crates/derive` | A procedural-macro crate (code that runs at compile time to generate code). It derives the shared boilerplate for the byte-backed value types. |
| `koffer-testutil` | `crates/testutil` | Dev-only test helpers: a deterministic test RNG and the known-answer-test vector parser. |

The embedded build compiles only the three firmware crates:

```sh
cargo build --target thumbv8m.main-none-eabihf -p koffer-common -p koffer-wire -p koffer-cryptography
```

`koffer-derive` is a compile-time dependency: its macros run on the host during the build and produce ordinary code, so nothing from it is linked into the firmware.

## The crypto-agility seam

Crypto-agility means the system can change which cryptographic algorithm it uses without rewriting the code around it. KOFFER achieves this with one idea: the algorithm is named on the wire by a small integer, and the receiver selects its backend from that integer alone.

That integer is the COSE algorithm codepoint. (COSE, defined in RFC 9052, is the standard binary format for signed and encrypted messages.) The two layers split the work cleanly:

- `koffer-wire` carries the codepoint but does not interpret it. Its `AlgId` type is an opaque CBOR integer; the wire layer only ferries it.
- `koffer-cryptography` owns the meaning. Its algorithm enums (`SigAlg`, `KemAlg`, `AeadAlg`) map each variant to a fixed codepoint with `cose_id()`, and recover the variant from a codepoint with `from_cose_id()`, which returns `None` for an unrecognized value.

So a signer writes its chosen algorithm's codepoint into the message, and a verifier reads the codepoint, looks up the matching backend, and proceeds. The verifier does not need to be told which profile the signer used, because the message names the algorithm. Switching a whole deployment to different algorithms is a single value change (the profile), with no per-algorithm edits to the flow.

The codepoints:

| Algorithm | Codepoint | Source |
|---|---|---|
| HSS/LMS (SHA-256) | -46 | IANA-registered (RFC 8778) |
| ML-DSA-65 | -65537 | Project-local (COSE Private Use range) |
| ML-DSA-87 | -65538 | Project-local |
| ML-KEM-768 | -65539 | Project-local |
| ML-KEM-1024 | -65540 | Project-local |
| X25519 + ML-KEM-768 | -65541 | Project-local |
| X25519 + ML-KEM-1024 | -65542 | Project-local |
| AES-256-GCM | 3 | IANA-registered (RFC 9053) |
| ChaCha20-Poly1305 | 24 | IANA-registered (RFC 9053) |

The post-quantum schemes have no registered COSE codepoint yet, so they are pinned to project-local values in the COSE Private Use range (below -65536, which IANA will never assign). If official codepoints are registered later, only the mapping in `koffer-cryptography` changes. Signatures and KEMs share one codepoint namespace, so every value above is distinct.

## The two profiles

A profile is one value that selects every algorithm for a deployment at once. `koffer-cryptography` defines two, and the whole system switches between them by changing this single value.

| Role | Showcase (default) | CNSA 2.0 |
|---|---|---|
| General-purpose signature | ML-DSA-65 | ML-DSA-87 |
| Key encapsulation (hybrid) | X25519 + ML-KEM-768 | X25519 + ML-KEM-1024 |
| Authenticated encryption | AES-256-GCM | AES-256-GCM |
| Key derivation | HKDF-SHA256 | HKDF-SHA384 |
| Hash | SHA-256 | SHA-384 |

Two points about the table:

- **The key encapsulation is hybrid.** It combines the classical X25519 key exchange with the post-quantum ML-KEM and mixes the two shared secrets together. The result stays secure if either one is later broken, so a future break of X25519 (by a quantum computer) or of ML-KEM (by cryptanalysis) does not by itself expose the key.
- **The AEAD choice differs.** Both profiles require AES-256-GCM. The Showcase profile also permits ChaCha20-Poly1305 as an alternative; the CNSA 2.0 profile is AES-256-GCM only. (CNSA 2.0 is a US government suite of quantum-resistant algorithms; the profile name reflects that alignment.)

The hash-based signature role (HSS/LMS) has a backend and a codepoint, but is not yet bound into a profile; it is added when its parameters are fixed.

## The wire formats

`koffer-wire` is `no_std` by default; heap-backed APIs are behind the `alloc` / `std` features. The parsed types borrow the input rather than copying it (zero-copy), and text fields are validated as printable ASCII at the parse boundary. The formats, from the lowest level to the highest:

**CBOR.** CBOR (RFC 8949) is a compact binary form of JSON. It is the base encoding for everything on the wire. The `codec` module is a thin wrapper over the `minicbor` backend; the encoders and decoders are written by hand rather than derived, so the exact byte layout is controlled.

**COSE.** COSE (RFC 9052) is the standard for signed and encrypted messages, built on CBOR. `koffer-wire` implements two structures:

- `COSE_Sign1` -- a single-signer signed message. It carries a protected header (with the signature algorithm codepoint), an optional key id, the payload (attached or detached), and the signature. The bytes that are actually signed are the `Sig_structure`, assembled per RFC 9052.
- `COSE_Encrypt` -- an encrypted container. It carries the AEAD algorithm codepoint, the nonce, the ciphertext, and a recipient holding the key-encapsulation material the receiver needs in order to derive the content key.

**SUIT manifest.** A manifest is the signed "packing slip" for a firmware update. `koffer-wire` implements a flat local profile of the IETF SUIT manifest model. A `Manifest` binds the (possibly encrypted) payload by its digest (a hash) plus metadata: a profile version, a sequence number, the target device class, the target slot, an optional version string, and optional encryption details. It is signed with `COSE_Sign1`, detached by default, so the firmware image ships unchanged and is referenced by its digest. The `binds()` method checks a computed digest against the manifest.

**Messages.** The host and the device talk in request/response messages. Each message is a flat CBOR array led by an integer tag: `[tag, ...fields]`. `Request` (host -> device) and `Response` (device -> host) are separate types with separate tag spaces. The requests and the responses they produce:

| Request (host -> device) | Response (device -> host) |
|---|---|
| `GetInfo` -- report device capabilities and state | `Info` |
| `InitKeys` -- generate the signing and KEM key pairs | `PublicKeys` |
| `Sign` -- sign a digest, with a consent prompt shown on the device | `CoseSign1` |
| `InstallEncryptedImage` -- install an encrypted firmware image | `BootDecision` |
| `Attest` -- sign a challenge nonce | `Attestation` |
| `Handshake` -- secure-channel setup (placeholder for now) | `Error` is returned on any failure |

**Framing.** USB CDC-ACM (the USB serial device class the hardware speaks) is a byte stream with no message boundaries. The `frame` module adds them: each message travels as a 4-byte big-endian length prefix followed by exactly that many body bytes. A `FrameReader` reassembles a continuous stream back into whole messages.

## Where to go next

- [demo.md](demo.md) runs the whole sign/verify and seal/open flow in software, with a step-by-step trace of every stage.
- The security-status document (added next in this documentation set) covers what is implemented today, a brief threat model, and what is not yet covered.

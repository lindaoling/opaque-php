# Examples

Each PHP file in this directory is a standalone command-line example. Run one
from the project root after installing Composer dependencies:

```bash
php examples/00_registration_login.php
```

The examples are intentionally small so each public protocol building block can
be inspected in isolation.

| File | Demonstrates |
| --- | --- |
| `00_registration_login.php` | Complete registration, mutual authentication, session key, and export key flow |
| `01_json_messages.php` | JSON transport with URL-safe base64 protocol fields |
| `02_custom_ksf.php` | Injecting an Argon2id password-stretching callback |
| `03_context_and_identity.php` | Binding both peers to an application context and explicit identities |
| `04_oprf.php` | Ristretto255 OPRF blind, evaluate, finalize, and key derivation operations |
| `05_envelope.php` | Envelope storage and recovery with explicit identities |
| `06_hkdf.php` | HKDF extract, expand, derive, and OPAQUE Expand-Label helpers |
| `07_ake_helpers.php` | AKE preamble, key schedule, Ristretto DH, and XOR helper |
| `08_validation_errors.php` | Explicit handling of malformed messages and invalid protocol state |
| `09_fake_record.php` | Unknown-user fake record response shape and authentication rejection |
| `10_aliases.php` | Backwards-compatible `OpaqueClient` and `OpaqueServer` names |
| `11_utilities.php` | URL-safe base64, JSON, and required-field helpers |
| `12_oprf_hashing.php` | Hash-to-scalar, hash-to-group, scalar sampling, and Ristretto group operations |

The protocol examples print lengths and verification results. They do not print
passwords, private keys, envelopes, or session key material.

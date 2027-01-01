# Security

## Reporting a vulnerability

Email security@surmount.systems. Do not open a public issue for a problem that is not already public. Say which revision, which algorithm, and what you observed.

## Scope

This C library's key generation, signing, and verification for secp256k1 Schnorr, ML-DSA-44, and SLH-DSA-SHA2-128s are in scope. Supported bindings and published packages (crates.io, PyPI, npm) are in scope. The code is reference code. The algorithms are specified by BIP 340, FIPS 204, and FIPS 205. This library is not a certified module.

## Supported revisions

Only the latest release (0.6.0 and later) is supported and there is no long-term support series. Revision 053e954534b13c1dbdc8ef4f9ae4d93bb301bab6 does not verify OpenSSL SLH-DSA-SHA2-128s pure-mode signatures. A tree that contains the pure-mode prefix and the FIPS 205 FORS index line does, as locked by tests/slh_dsa_sha2_openssl.c.

## SLH-DSA on 053e954

The public discussion is https://github.com/cryptoquick/libbitcoinpqc/issues/32.

Revision 053e954534b13c1dbdc8ef4f9ae4d93bb301bab6 is origin/main and the parent of 07b227d. It fails OpenSSL SLH-DSA-SHA2-128s pure-mode verification for two reasons. It signs and verifies the raw message, so the pure-mode prefix is absent. Its message_to_indices function uses the SPHINCS+ 3.1 order, (offset & 0x7) placed with << j, instead of the FIPS 205 FORS bit order.

Pure mode with an empty context prefixes the message with 0x00 || 0x00. Pre-hash and a caller context are not offered.

The reproduction links this tree's driver, tests/slh_dsa_sha2_openssl.c, to that revision's installed library. The driver calls bitcoin_pqc_verify only. Build it with this command:

```
nix build ./repro#checks.x86_64-linux.slh-dsa-main-rejects-openssl
```

For each valid signature the driver prints got -3 expected 0. got -3 is BITCOIN_PQC_ERROR_BAD_SIGNATURE. expected 0 is BITCOIN_PQC_OK. Those two lines are the proof. A non-zero exit alone is not the proof.

A FIPS 205 verifier and that pre-fix library do not accept each other's SLH-DSA signatures. The recorded failure is rejection of a valid signature, not acceptance of a forged one. ML-DSA-44 on the fixed tree matched all seven OpenSSL cases with no product change. Upstream master 7ec789ace6874d875f4bb84cb61b81155398167e does not have the FIPS 205 FORS order. A separate build that returned only that one index line to `(offset & 0x7)` and `<< j` was run. The shipped slh_dsa_sha2_openssl check rejected a valid OpenSSL signature (`baseline valid signature: got -3 expected 0`) and exited 8. That captured check is the evidence for keeping `(~offset & 0x7)` and `<< (SPX_FORS_HEIGHT - 1 - j)`. A separate build that drops only the prefix was not run. The repro proves the pre-fix revision as a whole. The maintainer said on 2026-11-26 that the library is not deployed so far as they know.

## Entropy and deterministic signatures

Callers supply entropy. Key generation needs 32 bytes of caller entropy for secp256k1 Schnorr and 128 bytes for ML-DSA-44 and SLH-DSA-SHA2-128s. See docs/user_provided_entropy.md. Never reuse one entropy buffer across different keys or algorithms. Independent keys need independent entropy. The entropy_demo reads 256 bytes and uses two independent 128-byte slices. Do not dump entropy to stdout. Wipe buffers after use. Do not leave secret files in /tmp; if you created /tmp/saved_entropy.bin, remove it with `rm -f /tmp/saved_entropy.bin`. Prefer `mktemp` and `chmod 600`, or pipe entropy without writing a file. Signing does not draw fresh randomness. slh_dsa_derandomize hashes the raw message. That domain byte is not the FIPS prefix. Do not expect byte-identical signatures from an OpenSSL hedged signer.

## Already public

Issue 32 and this reproduction are public. There is no embargo on that finding.

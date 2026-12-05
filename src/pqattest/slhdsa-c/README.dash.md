# slhdsa-c (vendored)

A portable C90 implementation of SLH-DSA (FIPS 205) from the Post-Quantum
Cryptography Alliance, used by `src/pqattest/` for the SLH-DSA-SHA2-192s
parameter set: the management key of an XMSS attestation key.

- Upstream: https://github.com/pq-code-package/slhdsa-c
- Version: commit `dbfe42e6b0268ba31d568166550ee5bffa3be67d` (2026-12-01)
- Licence: Apache-2.0 OR ISC OR MIT (see `LICENSE`)

What is here: `slh_dsa.c`, `slh_sha2.c`, `sha2_256.c`, `sha2_512.c`, their
headers, `README.md` and `LICENSE`, unmodified. Not copied: the SHAKE parameter
sets, the pre-hash variants, the tests, the proofs and the build files.

Upstream states that the library is work in progress and not yet recommended
for production use.

All external symbols are renamed with a `dash_slh_` prefix by
`src/pqattest/slhdsa_shim/slhdsa_namespace.h`, which the build force-includes.

To update: copy the same files from the new upstream commit, change the commit
above, add any new external symbol to the namespace header, and run
`test_dash --run_test=pqattest_slhdsa_tests` (FIPS 205 ACVP known-answer
vectors for SLH-DSA-SHA2-192s).

Do not edit files in this directory.

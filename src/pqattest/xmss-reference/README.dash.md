# xmss-reference (vendored)

Reference implementation of XMSS (RFC 8391) by Andreas Hülsing and Joost
Rijneveld.

- Upstream: https://github.com/XMSS/xmss-reference
- Version: commit `171ccbd26f098542a67eb5d2b128281c80bd71a6` (2021-03-16, upstream head)
- Licence: CC0 1.0 Universal (see `LICENSE`)

What is here: the library sources, unmodified. Not copied: `xmss.c` (the
OID-prefixed wrapper), `xmss_core_fast.c` (BDS traversal, which assumes leaves
are used in sequence), `randombytes.c`, `test/` and `ui/`.

Dash does not use upstream's OpenSSL dependency. `hash.c` includes
`<openssl/sha.h>`; the build puts `src/pqattest/xmss_shim/` first on the include
path, whose `openssl/sha.h` declares `SHA256` and `SHA512` implemented with
Dash's own `CSHA256` and `CSHA512`. All external symbols are renamed with a
`dash_xmss_` prefix by `src/pqattest/xmss_shim/xmss_namespace.h`, which the
build force-includes.

Do not edit files in this directory.

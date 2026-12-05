# RELIC in Dash Core

This directory is a subset of [RELIC](https://github.com/relic-toolkit/relic), an
elliptic-curve and pairing library, with one local change (see below).

| | |
|---|---|
| Upstream | https://github.com/relic-toolkit/relic |
| Version | release tag `0.8.0` |
| Commit | `97db921bf8cbf9221742c7655c5099b1741cb286` (2026-11-15) |
| Licence | Apache-2.0 OR LGPL-2.1-or-later (`LICENSE`, `LICENSE.Apache-2.0`, `LICENSE.LGPL-2.1`). Dash Core uses it under Apache-2.0. |

## What it is used for

BLS signatures on the pairing-friendly curve BLS24-509 (RELIC's `B24_P509`): the
field tower, both curve groups, the optimal ate pairing, subgroup checks and the
mapping of messages to the curve. `src/bls24` is the only code that includes
RELIC's headers.

## What was copied

From the upstream tree at the commit above, without changes to any file but
`src/relic_core.c`:

- `COPYRIGHT`, `LICENSE*`, `README.md`
- `include/` (all headers)
- `src/relic_conf.c`, `src/relic_core.c`, `src/relic_err.c`, `src/relic_util.c`,
  `src/relic_test.c`
- `src/arch`, `src/bn`, `src/dv`, `src/fp`, `src/fpx`, `src/ep`, `src/epx`,
  `src/pp`, `src/pc`, `src/md`, `src/rand`, `src/tmpl`, `src/low/easy`
- `test/test_{core,bn,dv,fp,fpx,ep,epx,pp,pc,md}.c`

Left out: the other arithmetic backends (`src/low/*` except `easy`), binary
fields and curves, Edwards curves, the protocol collection (`src/cp`), block
ciphers, multi-party code, benchmarks, demos, presets, documentation and
upstream's CMake files.

## Local change

`src/relic_core.c`: with `DASH_RELIC_NO_DEFAULT_CTX` defined the default context
`first_ctx` is not defined and `core_init()` fails when the thread has no context
set. Upstream keeps `first_ctx` in thread-local storage, 258 kB that every thread
of the process is given whether it uses the library or not: 17 MiB of resident
memory for a node and 38 MiB for a masternode, measured. `src/bls24` allocates a
thread's context when the thread first uses the curve and passes it with
`core_set()`. The define is set in `src/bls24/relic/relic_conf.h` for every build
but that of RELIC's own tests, which use the default context. `git diff
974e426484b -- src/relic` shows the change.

## How it is built

Upstream configures the library through CMake options that end up in a generated
`relic_conf.h`. Dash does not run upstream's build. `cmake/relic.cmake` lists the
sources and `src/bls24/relic/relic_conf.h` is the configuration, written out
once and the same for every host: BLS24-509 only, the portable C backend
(`ARITH=easy`, no assembly and no GMP), stack allocation, one context per
thread, error checking on.

`-DBUILD_RELIC_TESTS=ON` builds upstream's own test programs against that exact
configuration and registers them with CTest as `relic_*`.

## Updating

Copy the same set of paths from a newer upstream commit, update the table above,
regenerate nothing, and run the `relic_*` tests and `test_dash --run_test=bls24_tests`.
If upstream adds a configuration option, add it to `src/bls24/relic/relic_conf.h`.

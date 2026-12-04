#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""List the outputs of a UTXO snapshot whose script is OP_2 <32 bytes>.

That script is the post-quantum output type. An output that has it before the
type is active can be spent by anyone, and from the activation only by
whoever knows a script tree with that root. Run this on a snapshot of a
chain before the outputs are scheduled on it:

    dash-cli dumptxoutset /path/to/utxo.dat
    contrib/pqsig/scan_utxo_snapshot.py /path/to/utxo.dat

or have it ask a running node for the snapshot, with the command that
reaches the node (the node writes the file, so it has to be on this machine;
the file is removed afterwards):

    contrib/pqsig/scan_utxo_snapshot.py --dump dash-cli -testnet
"""

import os
import subprocess
import sys
import tempfile


def read_varint(f):
    """The variable-length integer of the coin database: base 128, most significant group first."""
    n = 0
    while True:
        byte = f.read(1)
        if not byte:
            raise EOFError
        n = (n << 7) | (byte[0] & 0x7f)
        if byte[0] & 0x80:
            n += 1
        else:
            return n


def decompress_amount(x):
    if x == 0:
        return 0
    x -= 1
    e = x % 10
    x //= 10
    if e < 9:
        d = (x % 9) + 1
        x //= 9
        n = x * 10 + d
    else:
        n = x + 1
    return n * 10 ** e


# Sizes of the data that follow the six compressed script forms
SPECIAL_SCRIPT_SIZES = (20, 20, 32, 32, 32, 32)


def main():
    if len(sys.argv) >= 3 and sys.argv[1] == "--dump":
        # In a directory of its own that the node can write to, as whatever user it runs: the node
        # refuses a file that exists, and nobody but its owner replaces a file in such a directory
        with tempfile.TemporaryDirectory(prefix="pq-utxo-scan-") as directory:
            os.chmod(directory, 0o1777)
            snapshot = os.path.join(directory, "utxo.dat")
            subprocess.run(sys.argv[2:] + ["dumptxoutset", snapshot], check=True, stdout=subprocess.DEVNULL)
            scan(snapshot)
    elif len(sys.argv) == 2 and not sys.argv[1].startswith("-"):
        scan(sys.argv[1])
    else:
        sys.exit(__doc__)


def scan(path):
    found = 0
    total = 0
    with open(path, "rb") as f:
        base = f.read(32)[::-1].hex()
        count = int.from_bytes(f.read(8), "little")
        for _ in range(count):
            txid = f.read(32)[::-1].hex()
            vout = int.from_bytes(f.read(4), "little")
            code = read_varint(f)
            amount = decompress_amount(read_varint(f))
            size = read_varint(f)
            if size < len(SPECIAL_SCRIPT_SIZES):
                f.read(SPECIAL_SCRIPT_SIZES[size])
                continue
            script = f.read(size - len(SPECIAL_SCRIPT_SIZES))
            if len(script) == 34 and script[0] == 0x52 and script[1] == 0x20:
                found += 1
                total += amount
                print(f"{txid}:{vout} height {code >> 1} {amount / 1e8:.8f} {script.hex()}")
        if f.read(1):
            sys.exit("the file is longer than the number of coins it announces")
    print(f"{found} outputs with an OP_2 <32 bytes> script, {total / 1e8:.8f} in all, among {count} coins at block {base}")


if __name__ == "__main__":
    main()

Creating P2PK and bare multisig outputs
---------------------------------------

- The wallet no longer creates transactions with pay-to-public-key (P2PK) or bare multisig outputs, which show
  their public keys before they are spent. `fundrawtransaction` refuses to fund one.

- `sendrawtransaction`, `submitpackage`, ProTx submission and the GUI's PSBT broadcast refuse such a transaction
  with the reason `p2pk` or `bare-multisig` (RPC error code -26). For each transaction, `testmempoolaccept` gives
  the same answer: `allowed: false` with that `reject-reason`, before any other result.

- A transaction that is already in the mempool, or that has an unspent output in the chain, creates nothing new and
  is not refused: submitting it again behaves as before. Platform withdrawals (asset unlocks), which a quorum
  creates, are never refused.

- The new option `-allowcreatepubkeyoutputs=1` restores the previous behaviour.

- Only what this node creates or submits at a user's request changes. The node accepts, relays, mines and
  InstantSend-locks such transactions as before when they come from peers, from blocks or from a reorganisation,
  or when the wallet rebroadcasts one it made earlier. `-permitbaremultisig` keeps its meaning and its default
  (`1`). A transaction that other software creates and broadcasts over the P2P network is not affected.

- The mining RPCs are not affected (for example `generateblock` with raw transactions, or `generatetodescriptor`
  with a `pk()` descriptor). Spending existing P2PK and bare multisig outputs is not affected either.

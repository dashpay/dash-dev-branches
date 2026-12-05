Updated settings
----------------

- `-permitbaremultisig` now defaults to `0`, and its meaning changes. A transaction that creates a bare
  (non-P2SH) multisig output, which puts every public key on the chain from the moment it is created, is
  still accepted into the mempool, but with the option off the node does not relay it, serve it to peers
  or put it in its block templates, and a masternode does not vote to InstantSend-lock it while it is
  unconfirmed. Once it is in a block it is locked as before, so ChainLocks do not wait for it. An
  InstantSend-locked transaction is relayed and mined as usual. `sendrawtransaction` and
  `testmempoolaccept` refuse such a transaction submitted to the node itself (reject reason
  `bare-multisig`) unless it is InstantSend-locked. Before, `-permitbaremultisig=0` made the mempool
  refuse such transactions; it no longer does. Spending existing bare multisig outputs is not affected.
  `-permitbaremultisig=1` restores the old behaviour.

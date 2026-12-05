Updated settings
----------------

- A transaction that creates a pay-to-public-key (P2PK) output, which puts its public key on the chain
  from the moment it is created, is still accepted into the mempool, but by default the node no longer
  relays it, serves it to peers, or puts it in its block templates, and a masternode does not vote to
  InstantSend-lock it while it is unconfirmed. Once it is in a block it is locked as before, so
  ChainLocks do not wait for it. An InstantSend-locked transaction is relayed and mined as usual.
  `sendrawtransaction` and `testmempoolaccept` refuse such a transaction submitted to the node itself
  (reject reason `p2pk`) unless it is InstantSend-locked, since the node would not relay it. Spending
  existing P2PK outputs, coinbase outputs and asset unlocks are not affected. The new option
  `-permitp2pk=1` restores the old behaviour.

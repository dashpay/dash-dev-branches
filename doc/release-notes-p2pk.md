Updated settings
----------------

- A transaction that creates a pay-to-public-key (P2PK) output is no longer relayed or mined by
  default (reject reason `p2pk`). Such an output puts its public key on the chain from the moment it
  is created. Spending existing P2PK outputs stays standard, and coinbase outputs are not affected.
  The new option `-permitp2pk=1` restores the old policy.
- Masternodes that run an older version, or `-permitp2pk=1`, still accept such transactions and can
  InstantSend-lock them. A node with the new default accepts a P2PK-creating transaction anyway once
  an InstantSend lock for it is known (the lock arrived first and waits for the transaction, or
  arrived later and the transaction is fetched again), so every node binds to the same lock and
  refuses conflicting spends. Without a lock the new default applies.

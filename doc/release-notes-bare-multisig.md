Updated settings
----------------

- `-permitbaremultisig` now defaults to `0`: a transaction that creates a bare (non-P2SH) multisig
  output is no longer relayed or mined by default. Bare multisig outputs put every public key on the
  chain from the moment they are created. Spending existing bare multisig outputs stays standard.
  `-permitbaremultisig=1` restores the old policy.
- Masternodes that run an older version, or `-permitbaremultisig=1`, still accept such transactions
  and can InstantSend-lock them. A node with the new default accepts a bare-multisig-creating
  transaction anyway once an InstantSend lock for it is known, so every node binds to the same lock
  and refuses conflicting spends. Without a lock the new default applies.

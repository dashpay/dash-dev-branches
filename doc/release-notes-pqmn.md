Post-quantum masternode keys and the predefined withdrawal address
------------------------------------------------------------------

This release contains the code for lattice (ML-DSA, FIPS 204) keys of masternodes. It is not
active on mainnet or testnet and has no activation parameters there: nothing changes for those
networks. On a devnet or on regtest it is switched on with `-pqmnactivationheight=<height>`
(and optionally `-pqmnregheight` and `-pqmndeadlineheight`) on every node.

Once active:

- A masternode can have a lattice owner key (ML-DSA-87), voting key (ML-DSA-44) and operator
  key (ML-DSA-65), registered with the new transaction `ProUpPqTx` (type 19) or with the
  registration itself. From the block that gives a masternode a lattice owner key, its ECDSA
  owner key signs nothing for it, and a registration on its collateral no longer replaces it.
  The operator signs with its BLS key and its lattice key.
- An owner can give the masternode a **predefined withdrawal address**: the one address its
  collateral may ever be sent to. A spend of the collateral that does not pay that address its
  full value is invalid. Only the lattice owner key sets, changes or removes the address.
- Governance votes and triggers of a masternode with lattice keys carry lattice signatures, as
  does `mnauth` (`-masternodepqkey=<seed>` gives a masternode its operator's lattice key).

New RPCs: `protx pq_keygen`, `pq_sign`, `pq_pop`, `pq_pop_registration`, `pq_key`,
`pq_status`, `pq_register`, `pq_register_operator`, `pq_set_withdrawal_address`,
`pq_clear_withdrawal_address`, `pq_move`. `protx register*` accepts `pqKeys`,
`protx update_service`, `update_registrar` and `revoke` accept the seed of the lattice key
that signs, and `gobject vote-many` / `vote-alias` accept `pqVotingSeed`.

Updated RPCs: `protx info`, `protx list` and `protx diff` show `state.pq` for a masternode
with lattice data (`ownerKeyId`, `votingKeyId`, `operatorKeyId`, `classicalAuthHeight`,
`withdrawalAddressSet`, `withdrawalScript`, `withdrawalAddress`); `getdeploymentinfo` shows
the entry `pqmn` on a chain where it is scheduled.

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
  owner key signs nothing for it. The operator signs with its BLS key and its lattice key.
- An owner can give the masternode a **predefined withdrawal address**: the one address its
  collateral may ever be sent to. A spend of the collateral that does not pay that address its
  full value is invalid, and while an address is set a registration on the collateral no
  longer replaces the masternode.
- The first address of a masternode needs the consent of the key that controls the coins: a
  message signature of the collateral's key that names the masternode, the collateral, the
  chain and the lattice owner key that may choose addresses from then on. A hardware wallet
  gives it as it signs any message (`protx pq_withdrawal_consent` prints the message; a wallet
  that holds the collateral's key signs by itself). After that only the lattice owner key
  changes or removes the address, and after a removal it can set one again with the same
  consent: removing the address does not take the consent back. The consent publishes the
  collateral's public key: from then
  on the collateral is protected by the rule and not by the hash of its key. The collateral
  must be an ordinary key address (P2PKH); a shared masternode has no address.
- One operator lattice key is one masternode's: a transaction that would give a masternode a
  key that another masternode of the list has is invalid (`bad-protx-dup-key`). An operator
  of several masternodes makes a key for each, and a collateral that moves into a new
  registration gets a new operator key.
- Governance votes and triggers of a masternode with lattice keys carry lattice signatures, as
  does `mnauth` (`-masternodepqkey=<seed or file:path>` gives a masternode its operator's
  lattice key).

Order of steps for an owner. (1) While no elliptic curve key is at risk: register the lattice
owner, voting and operator keys in one `protx pq_register` signed by the ECDSA owner key, and
name the operator's key in it (a bootstrap that names no operator key removes one the operator
set with its BLS key, and the RPC warns when it leaves a BLS-set operator key or an ECDSA
voting key in place). (2) Sign the consent with the collateral's key and set the address, in
the same transaction or a later one. An address protects a collateral only if it is set before
the collateral's key can be forged: afterwards whoever forges that key spends the coins first,
and nothing in these rules can prevent it. (3) Give the operator the seed's file, restart the
masternode with `-masternodepqkey`, and check `masternode status`.

For operators:

- `masternode status` has `pqOperatorKey` when the masternode's entry names a lattice operator
  key: the registered key, the configured one, the height from which peers require it, and
  `MISSING` or `MISMATCH` if the node cannot sign with it. The same is logged as a warning at
  start and at every block. For `-pqmnmnauthgrace` blocks (576) after a key is registered
  peers still accept the BLS key alone, so there is a day to restart; after that the
  masternode is not a verified peer, its DKG messages are not accepted and it will be banned.
- The deadline is two heights. From the selection height, one life of the chain's
  longest-lived quorum before the deadline (3,456 blocks, six days, on mainnet and testnet), a
  masternode without every lattice key is still paid and still valid but is no longer
  selected for new quorums (`state.pq.quorumExcluded`, and not valid in the simplified
  masternode list that light clients select quorum members from). At the deadline it is
  banned. Register before the selection height.
- A node refuses to start on a data directory that was written with these rules active if it
  is started without them or with another activation height, and the reverse. A devnet data
  directory written by an earlier build of this code with lattice keys in it needs `-reindex`.

Mempool: a provider transaction signed with the authority of a masternode's owner replaces
transactions of that masternode signed with the operator's, if it pays their fees and its own
relay fee (`protx-replacement-fee` otherwise: raise the fee, for a wallet with `settxfee`).

InstantSend: a transaction that gives a collateral a withdrawal address conflicts with an
InstantSend lock on a spend of that collateral as a second spend would, in the mempool and in
a block, and a spend of a collateral whose address was removed is locked only once the removal
is settled.

New RPCs: `protx pq_keygen`, `pq_sign`, `pq_pop`, `pq_pop_registration`, `pq_key`,
`pq_status`, `pq_register`, `pq_register_operator`, `pq_withdrawal_consent`,
`pq_set_withdrawal_address`, `pq_clear_withdrawal_address`, `pq_move`. `protx pq_sign` builds
the message it signs from named fields and returns it. A seed is given as 64 hex characters or
as `file:<path>`; `protx` and `gobject` commands are kept out of the GUI console history.
`protx register*` accepts `pqKeys`, `protx update_service`, `update_registrar` and `revoke`
accept the seed of the lattice key that signs, and `gobject vote-many` / `vote-alias` accept
`pqVotingSeed`.

Updated RPCs: `protx info`, `protx list` and `protx diff` show `state.pq` for a masternode
with lattice data (`ownerKeyId`, `votingKeyId`, `operatorKeyId`, `operatorKeyHeight`,
`classicalAuthHeight`, `quorumExcluded`, `withdrawalAddressSet`, `withdrawalScript`,
`withdrawalAddress`); `getdeploymentinfo` shows the entry `pqmn`, with `selection_height`, on a
chain where it is scheduled; `getpeerinfo` has `verified_pq_operator_key` for a masternode peer
that authenticated with its lattice key.

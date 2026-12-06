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
- The operator's key on BLS24-509 is registered as role 4 of the same key entries
  (`operatorBls24`; a 256-byte key and a 64-byte proof of possession). Nothing signs with it in
  this release. This build cannot verify such a key and refuses every entry of role 4
  (`bad-protx-pq-pop`), in the mempool and in a block: the curve's library must be merged
  before these rules are activated anywhere.
- The operator's BLS key sets the operator's post-quantum keys (role 3, role 4 or both) only
  while the masternode has neither; set both in one transaction (`protx pq_register_operator
  <proTxHash> <operatorKey> <seed> <bls24Key>`, whose fourth argument is new). Afterwards only
  the owner sets, replaces or clears them: the operator no longer replaces its own lattice key.
  The owner's first lattice key clears both unless it names them again, and appointing another
  operator (`ProUpRegTx`, `ProUpSharedRegTx`) or `ProUpRevTx` clears both.
- An owner can give the masternode a **predefined withdrawal address**: the one address its
  collateral may ever be sent to. From the block that sets it, a registration on the collateral
  no longer replaces the masternode. From 576 blocks after that block (8 on devnet and
  regtest; `withdrawalAddressEffectiveHeight`), a spend of the collateral that does not pay
  that address its full value is invalid, and only the lattice owner key moves the collateral
  into a new registration. An address can be replaced by another, which keeps the first one's
  heights. It cannot be removed: a collateral that has an address has one until it is spent.
- Every transaction that sets an address carries the consent of the key that controls the
  coins **to that address**: a message signature of the collateral's key over the text

      <address> is the withdrawal address of Dash masternode <proTxHash> (collateral <txid>:<n>, chain <main|test|devnet|regtest>)

  (`protx pq_withdrawal_consent <proTxHash> <address>` prints it, with the address whose key
  signs and the SHA-256 of the text). The lattice owner key signs the transaction as well:
  neither key sets an address without the other. The collateral must be an ordinary key
  address (P2PKH); a shared masternode has no address. The consent publishes the collateral's
  public key: from then on the collateral is protected by the rule and not by the hash of its
  key.
- One operator lattice key, or key on BLS24-509, is one masternode's: a transaction that would
  give a masternode a key that another masternode of the list has is invalid
  (`bad-protx-dup-key`). An operator of several masternodes makes a key for each, and a
  collateral that moves into a new registration gets a new operator key.
- Governance votes and triggers of a masternode with lattice keys carry lattice signatures, as
  does `mnauth` (`-masternodepqkey` gives a masternode its operator's lattice key).

What the holder of a collateral checks before signing a consent:

- **The text begins with your own address**, one you can spend from, read on the device that
  signs. A consent sends the coins nowhere but to the address in it, whoever holds the
  masternode's lattice owner key. Never sign a consent that begins with an address you did not
  choose.
- **What each device shows.**
  - **Trezor (both models): first the address that signs, then the text.** The first address
    on the screen is your collateral's own, the key that signs. It is always yours and is
    not the one to check. The address to check is the first word of the message on the
    screens after it (the text is about 236 characters, four pages on a Trezor One, and the
    address breaks across the first two lines of the first page). Compare all of it.
  - **Ledger (the Dash app): only a hash.** The Dash app shows "Message hash" and 64 hex
    characters for every message and never the text, so you cannot check the address on the
    device. Check it on a second machine that whoever asks you to sign does not control: the
    text is made of public data only (the address, the masternode's `proTxHash`, the
    collateral's outpoint, the chain), so write it out yourself with your own address, compute
    `printf '%s' '<text>' | sha256sum` (no line end after the text), and compare the result
    with what the device shows, without regard to upper and lower case. `signMessageSha256`
    of `protx pq_withdrawal_consent` is the same number when it comes from a node of your
    own. A hash that somebody else gives you tells you nothing. **A Dash app for Ledger
    that shows the text of a message is a requirement before these rules are activated on
    mainnet.**
  - **Dash Core** (`signmessage`, `signmessagewithprivkey`) shows nothing and signs what it is
    given: read the text before you pass it.
- **The signature has one valid encoding** (a header byte from 27 to 34 and the lower of the
  two values of S; `bad-protx-pq-withdrawal-consent` otherwise). Dash Core signs in it, and
  `protx pq_set_withdrawal_address` and `pq_register` bring a `collateralSig` that a device
  made in another encoding into it, so a holder has nothing to do for this.
- **`protx pq_withdrawal_consent` refuses** when the masternode already has a lattice owner key
  and you do not give that key's seed (`ownerSeed`). It then names the key and the last block
  in which an elliptic curve key decided about the masternode's lattice keys. If you did not
  register that key, whoever holds the masternode's ECDSA owner key did. Do not consent to
  anything for it: register the masternode anew on its collateral (the collateral's key can
  always do that while no address is set), with lattice keys of your own.
- A wallet that holds the collateral's key signs the consent by itself only when the seed of
  the lattice owner key is given in the same command. For an owner key that is given as a
  public key with its proof (somebody else's), pass the consent as `collateralSig`.
- A consent names no lattice owner key and does not expire. The masternode's lattice owner key,
  also a later one, can set again an address you consented to earlier for this masternode and
  collateral. A new registration is a new masternode: no earlier consent applies to it.

Order of steps for an owner. (1) While no elliptic curve key is at risk: register the lattice
owner, voting and operator keys in one `protx pq_register` signed by the ECDSA owner key, and
name the operator's key in it (a bootstrap that names no operator key removes one the operator
set with its BLS key, and the RPC warns when it leaves a BLS-set operator key or an ECDSA
voting key in place). (2) Sign the consent to your withdrawal address with the collateral's
key and set the address, in the same transaction or a later one. Changing the address later
costs one more signature of the collateral's key, for the new address. An address protects a
collateral only if it is set before the collateral's key can be forged: afterwards whoever
forges that key spends the coins first, and nothing in these rules can prevent it. Once an
address is set, a forger of the collateral's key can sign consents but cannot use them without
the lattice owner key, and can send the coins only to the address. (3) Give the operator the
seed's file, restart the masternode with `-masternodepqkey`, and check `masternode status`.

Seeds:

- A seed is given to an RPC as 64 hex characters or as `file:<name>`, the name of a file in
  the node's seed directory (`pqseeds` in the data directory of the network, or `-pqseeddir`).
  The name is a file name and nothing else: no path, no `..`. On Linux and macOS the file
  must be a regular file with one name (no link of either kind), must belong to the user the
  node runs as and be accessible to nobody else (`chmod 600`), and the directory must not be
  writable by its group or by others (`chmod 700` or `755`): a seed that others can read, or a directory in
  which others can put a file, is refused with the reason. The directory's owner is not
  checked: a directory that belongs to another user is accepted, and that user can rename,
  remove or exchange the node's seed files in it. Keep the seed directory owned by the
  user the node runs as. On Windows none of these checks is made: the name is checked, and
  that what it names, after any link is followed, is a regular file; links of either kind
  are not detected. Keep the seed directory where only the node's account can write and
  read. `-masternodepqkey` in the node's
  own configuration also takes `file:<absolute path>`, and a file it names in either form
  may be a link and have other permissions (a mounted secret is a link that belongs to
  root): there the operator answers for who can read it. With hex a seed is in the shell history and in the process list;
  `dash-cli -stdin` and the seed directory avoid both. `protx` and `gobject` commands are kept
  out of the GUI console history.
- `protx pq_keygen` returns the seed of a key it makes. Given a seed it returns the public key
  and the identifier and not the seed, and it reads no file.
- **`rpcwhitelist` is per method, and `protx` is the wallet.** A user who may call `protx`
  (a dashboard that calls `protx list`) may call every `protx` command. With an unlocked
  wallet that is everything the wallet's keys can do to a masternode, as it always was
  (`protx register_fund` pays the wallet's coins into a collateral at any address). With
  these rules it includes this: **for a masternode that has no lattice owner key yet, a
  wallet that holds its ECDSA owner key and its collateral's key lets such a user register a
  lattice owner key of the user's own and set a withdrawal address of the user's own**, in
  one `protx pq_register`; the wallet signs both, and no seed in the seed directory is
  needed for it. The user can also make the node sign provider transactions, proofs and
  `pq_sign` messages with every seed in the seed directory, and so act as the owner, voter or
  operator of those masternodes. It cannot read a seed, and it cannot make the node read any
  other file. Give `protx` to nobody you would not give the unlocked wallet to; a dashboard
  gets a node without a wallet. Keep in a node's seed directory only the seeds
  that node needs (a masternode needs its operator seed, and that only as `-masternodepqkey`),
  and keep owner and voting seeds on the machine that signs for the owner.

For operators:

- `masternode status` has `pqOperatorKey` when the masternode's entry names a lattice operator
  key: the registered key, the configured one, the height from which peers require it, and
  `MISSING` or `MISMATCH` if the node cannot sign with it. The same is logged as a warning at
  start and at every block.
- After a key is registered, peers still accept the BLS key alone for 576 to 720 blocks (24
  to 30 hours; `-pqmnmnauthgrace` blocks and up to a quarter of that more): each masternode
  has a height of its own in that last quarter, a function of its registration, shown as
  `requiredFromHeight`. Until that height whoever has the BLS key alone can still be taken
  for the masternode by peers it is not connected to.
  During the grace, connections that came with the BLS key alone are closed one by one at
  random times, and all that are left are closed at that height. A masternode whose node does
  not have the key by then is not a verified peer, its DKG messages are not accepted, and it
  will be banned.
- **Registering operator keys in bulk.** An owner or a hosting service that registers the
  operator keys of many masternodes in one block starts the same day for all of them. The
  heights at which their peers require the key are spread over six hours, so they do not all
  drop out of their quorums in one block; but masternodes that are still without their key
  then are lost to their quorums within those six hours. Register in batches, or make sure
  that each operator has restarted with the key before the next batch.
- The deadline is two heights. From the selection height, one life of the chain's
  longest-lived quorum before the deadline (3,456 blocks, six days, on mainnet and testnet), a
  masternode without every lattice key is still paid and still valid but is no longer
  selected for new quorums (`state.pq.quorumExcluded`, and not valid in the simplified
  masternode list that light clients select quorum members from). A quorum's members are
  selected from the masternode list eight blocks before its first block, so the first quorums
  without such masternodes are those that begin eight blocks after the selection height. At
  the deadline the masternode is banned. Register before the selection height.
- A node refuses to start on a data directory that was written with these rules active if it
  is started without them or with another activation height, and the reverse. A devnet data
  directory written by an earlier build of this code with lattice keys in it needs `-reindex`
  (the stored masternode state has grown).
  A devnet on which an earlier build set a withdrawal address, removed one, or let two
  masternodes share an operator lattice key has blocks that these rules refuse: it is started
  anew.

Mempool: a provider transaction signed with the authority of a masternode's owner (a
`ProUpPqTx` of an owner key, or a move of the collateral) replaces transactions of that
masternode signed with the operator's, if it pays their fees and its own relay fee. If it does
not, the RPC answers

    protx-replacement-fee, <fee paid> < <fee required> duffs: it must pay for the masternode's waiting transactions that it replaces; raise the fee rate (settxfee), and -maxtxfee if that caps the fee (code -26)

Raise the wallet's fee rate with `settxfee` so that the fee reaches the second number, and
send again. A wallet pays no fee above `-maxtxfee` (0.1 DASH by default): if somebody keeps a
transaction with a fee near that waiting for your masternode, start the wallet with a higher
`-maxtxfee` as well. Whoever does that pays the fee each time his transaction is mined. Between
two transactions of the kinds that existed before (a `ProUpRegTx` and a `ProUpServTx`) nothing
changes: the first to arrive waits and the other is refused. Nothing is replaced inside a
package: `submitpackage` and `testmempoolaccept` with several transactions refuse a provider
transaction that would replace a waiting one (`protx-replacement-in-package`), and a package
in which a `ProUpPqTx`, a registration with lattice keys or a move of a collateral stands
next to another provider transaction (`package-protx-pq-not-alone`). Send such a transaction
alone.

InstantSend: no lock overrides the block that sets a withdrawal address. A lock made before
that block on a spend of the collateral binds as any lock does until the address is in force;
from then on a lock that has the collateral among its inputs decides nothing, about any of its
inputs, and a block's spend of the collateral removes it. Masternodes make no lock for a spend
of a collateral that has an address: such a spend is confirmed by a block. Without ChainLocks, a
node that learns such a lock only after the collateral was spent treats it as any lock it learns
late; with ChainLocks the blocks are locked and the lock decides nothing.

New RPCs: `protx pq_keygen`, `pq_sign`, `pq_pop`, `pq_pop_registration`, `pq_key`,
`pq_status`, `pq_register`, `pq_register_operator`, `pq_withdrawal_consent`,
`pq_set_withdrawal_address`, `pq_move`. `protx pq_sign` builds the message it signs from named
fields and returns it. `protx register*` accepts `pqKeys`, `protx update_service`,
`update_registrar` and `revoke` accept the seed of the lattice key that signs, and
`gobject vote-many` / `vote-alias` accept `pqVotingSeed`.

Updated RPCs: `protx info`, `protx list` and `protx diff` show `state.pq` for a masternode
with lattice data (`ownerKeyId`, `votingKeyId`, `operatorKeyId`, `operatorKeyHeight`,
`pubKeyOperatorBls24`, `classicalAuthHeight`, `quorumExcluded`, `withdrawalAddressSet`,
`withdrawalScript`, `withdrawalAddress`, `withdrawalAddressSetHeight`,
`withdrawalAddressEffectiveHeight`); `getdeploymentinfo` shows the entry `pqmn`, with `selection_height`, on a
chain where it is scheduled; `getpeerinfo` has `verified_pq_operator_key` for a masternode peer
that authenticated with its lattice key.

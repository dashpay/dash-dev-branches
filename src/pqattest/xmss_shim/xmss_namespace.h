// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQATTEST_XMSS_SHIM_XMSS_NAMESPACE_H
#define BITCOIN_PQATTEST_XMSS_SHIM_XMSS_NAMESPACE_H

/* Force-included into every xmss-reference source and into the C++ code that
 * calls it, so that the library's unprefixed external symbols cannot collide
 * with another library in the same binary. */

#define KeccakF1600_StatePermute dash_xmss_KeccakF1600_StatePermute
#define shake128 dash_xmss_shake128
#define shake256 dash_xmss_shake256
#define addr_to_bytes dash_xmss_addr_to_bytes
#define prf dash_xmss_prf
#define prf_keygen dash_xmss_prf_keygen
#define h_msg dash_xmss_h_msg
#define hash_message dash_xmss_hash_message
#define thash_h dash_xmss_thash_h
#define thash_f dash_xmss_thash_f
#define set_layer_addr dash_xmss_set_layer_addr
#define set_tree_addr dash_xmss_set_tree_addr
#define set_type dash_xmss_set_type
#define set_key_and_mask dash_xmss_set_key_and_mask
#define copy_subtree_addr dash_xmss_copy_subtree_addr
#define set_ots_addr dash_xmss_set_ots_addr
#define set_chain_addr dash_xmss_set_chain_addr
#define set_hash_addr dash_xmss_set_hash_addr
#define set_ltree_addr dash_xmss_set_ltree_addr
#define set_tree_height dash_xmss_set_tree_height
#define set_tree_index dash_xmss_set_tree_index
#define ull_to_bytes dash_xmss_ull_to_bytes
#define bytes_to_ull dash_xmss_bytes_to_ull
#define wots_pkgen dash_xmss_wots_pkgen
#define wots_sign dash_xmss_wots_sign
#define wots_pk_from_sig dash_xmss_wots_pk_from_sig
#define gen_leaf_wots dash_xmss_gen_leaf_wots
#define xmss_core_sign_open dash_xmss_xmss_core_sign_open
#define xmssmt_core_sign_open dash_xmss_xmssmt_core_sign_open
#define xmss_xmssmt_core_sk_bytes dash_xmss_xmss_xmssmt_core_sk_bytes
#define xmss_core_keypair dash_xmss_xmss_core_keypair
#define xmss_core_sign dash_xmss_xmss_core_sign
#define xmssmt_core_seed_keypair dash_xmss_xmssmt_core_seed_keypair
#define xmssmt_core_keypair dash_xmss_xmssmt_core_keypair
#define xmssmt_core_sign dash_xmss_xmssmt_core_sign
#define xmss_str_to_oid dash_xmss_xmss_str_to_oid
#define xmssmt_str_to_oid dash_xmss_xmssmt_str_to_oid
#define xmss_parse_oid dash_xmss_xmss_parse_oid
#define xmssmt_parse_oid dash_xmss_xmssmt_parse_oid
#define xmss_xmssmt_initialize_params dash_xmss_xmss_xmssmt_initialize_params
#define randombytes dash_xmss_randombytes

#endif // BITCOIN_PQATTEST_XMSS_SHIM_XMSS_NAMESPACE_H

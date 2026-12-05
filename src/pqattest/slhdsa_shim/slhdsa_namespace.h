// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQATTEST_SLHDSA_SHIM_SLHDSA_NAMESPACE_H
#define BITCOIN_PQATTEST_SLHDSA_SHIM_SLHDSA_NAMESPACE_H

/* Force-included into every slhdsa-c source and included by the C++ code that
 * calls it, so that the library's unprefixed external symbols cannot collide
 * with another library, or another copy of this one, in the same binary. */

#define sha2_224 dash_slh_sha2_224
#define sha2_224_init dash_slh_sha2_224_init
#define sha2_256 dash_slh_sha2_256
#define sha2_256_compress dash_slh_sha2_256_compress
#define sha2_256_copy dash_slh_sha2_256_copy
#define sha2_256_final_len dash_slh_sha2_256_final_len
#define sha2_256_final_pad dash_slh_sha2_256_final_pad
#define sha2_256_init dash_slh_sha2_256_init
#define sha2_256_update dash_slh_sha2_256_update
#define sha2_384 dash_slh_sha2_384
#define sha2_384_init dash_slh_sha2_384_init
#define sha2_512 dash_slh_sha2_512
#define sha2_512_224 dash_slh_sha2_512_224
#define sha2_512_224_init dash_slh_sha2_512_224_init
#define sha2_512_256 dash_slh_sha2_512_256
#define sha2_512_256_init dash_slh_sha2_512_256_init
#define sha2_512_compress dash_slh_sha2_512_compress
#define sha2_512_copy dash_slh_sha2_512_copy
#define sha2_512_final_len dash_slh_sha2_512_final_len
#define sha2_512_final_pad dash_slh_sha2_512_final_pad
#define sha2_512_init dash_slh_sha2_512_init
#define sha2_512_update dash_slh_sha2_512_update
#define slh_alg_id dash_slh_slh_alg_id
#define slh_dsa_sha2_128f dash_slh_slh_dsa_sha2_128f
#define slh_dsa_sha2_128s dash_slh_slh_dsa_sha2_128s
#define slh_dsa_sha2_192f dash_slh_slh_dsa_sha2_192f
#define slh_dsa_sha2_192s dash_slh_slh_dsa_sha2_192s
#define slh_dsa_sha2_256f dash_slh_slh_dsa_sha2_256f
#define slh_dsa_sha2_256s dash_slh_slh_dsa_sha2_256s
#define slh_keygen dash_slh_slh_keygen
#define slh_keygen_internal dash_slh_slh_keygen_internal
#define slh_pk_sz dash_slh_slh_pk_sz
#define slh_sign dash_slh_slh_sign
#define slh_sign_internal dash_slh_slh_sign_internal
#define slh_sig_sz dash_slh_slh_sig_sz
#define slh_sk_sz dash_slh_slh_sk_sz
#define slh_verify dash_slh_slh_verify
#define slh_verify_internal dash_slh_slh_verify_internal

#endif // BITCOIN_PQATTEST_SLHDSA_SHIM_SLHDSA_NAMESPACE_H

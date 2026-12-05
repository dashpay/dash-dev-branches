// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQATTEST_XMSS_SHIM_OPENSSL_SHA_H
#define BITCOIN_PQATTEST_XMSS_SHIM_OPENSSL_SHA_H

/* Stands in for OpenSSL's header when building the vendored xmss-reference:
 * the two one-shot functions it calls are provided by Dash's own SHA-2
 * implementations (see xmss_shim/shim.cpp). */

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

unsigned char* dash_xmss_SHA256(const unsigned char* data, size_t len, unsigned char* out);
unsigned char* dash_xmss_SHA512(const unsigned char* data, size_t len, unsigned char* out);

#ifdef __cplusplus
}
#endif

#define SHA256 dash_xmss_SHA256
#define SHA512 dash_xmss_SHA512

#endif // BITCOIN_PQATTEST_XMSS_SHIM_OPENSSL_SHA_H

// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqattest/xmss_shim/openssl/sha.h>

#include <crypto/sha256.h>
#include <crypto/sha512.h>
#include <random.h>
#include <span.h>

extern "C" {

unsigned char* dash_xmss_SHA256(const unsigned char* data, size_t len, unsigned char* out)
{
    CSHA256().Write(data, len).Finalize(out);
    return out;
}

unsigned char* dash_xmss_SHA512(const unsigned char* data, size_t len, unsigned char* out)
{
    CSHA512().Write(data, len).Finalize(out);
    return out;
}

void dash_xmss_randombytes(unsigned char* out, unsigned long long len)
{
    // GetStrongRandBytes serves at most 32 bytes per call.
    while (len > 0) {
        const size_t chunk{len < 32 ? static_cast<size_t>(len) : 32};
        GetStrongRandBytes(Span<unsigned char>{out, chunk});
        out += chunk;
        len -= chunk;
    }
}

} // extern "C"

// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/sha256.h>
#include <pqsig/pqsig.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>
#include <wallet/bip39.h>
#include <wallet/hardenedtree.h>

#include <boost/test/unit_test.hpp>

#include <string>
#include <variant>
#include <vector>

using wallet::hardened::Node;

namespace {
// key-wallet's mnemonic and pinned values (rust-dashcore, key-wallet/src/derivation_hardened.rs at
// 4c6424699), which key-wallet checked against Python's hmac and hashlib and OpenSSL 4.1.0
const SecureString MNEMONIC{"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"};

using Level = std::variant<uint32_t, std::array<unsigned char, 32>>;

std::array<unsigned char, 32> Id(unsigned char byte)
{
    std::array<unsigned char, 32> id;
    id.fill(byte);
    return id;
}

Node Master()
{
    SecureVector seed;
    CMnemonic::ToSeed(MNEMONIC, "", seed);
    return Node::Master(seed);
}

struct Case {
    std::vector<Level> path;
    std::string tag;
    std::string secret;
    std::string chain_code;
    std::string private_key;
    //! SHA-256 of the SLH-DSA public key, for the SLH-DSA cases
    std::string public_key_sha256;
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(hardenedtree_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(key_wallet_vectors)
{
    const Node master{Master()};
    BOOST_CHECK_EQUAL(HexStr(master.Secret()), "4b6122d0eaee497ecfd07ac77a9dfccffcfa6594b92a3e371e74395cb5452943");
    BOOST_CHECK_EQUAL(HexStr(master.ChainCode()), "7f7c89ccad0f3453f750b7734f01f6dc2bf30201d4d94a9ec23e008b607125bd");

    const std::vector<Case> cases{
        {{9u, 5u, 5u, 0u, 5u, 0u, 0u}, "Dash hardened ML_DSA_65",
         "6e3944b3575c84c18484f42a7a335a004255924f06ce7746fc321bb0f142b945",
         "1fa7f02cca8c254e395b600aa9585cc06d8340751962483af59d22c163bc50ab",
         "92ba895483fb7deb24c6b22f50d499fd1a7d88bb7749c06d71b3575ed76506a2", ""},
        {{9u, 5u, 5u, 0u, 8u, 0u, 0u}, "Dash hardened SLH_DSA_SHA2_128S",
         "4c5775c800e84de2655d6e26a5a5361e804ef05ac7c0f21ac9700094e0dbd5d4",
         "834759d9e696e9248b258d22c7234c9d3e30c0436d73a86525796f203ff42e0a",
         "2c77268721f6e143259dbf887a80aa4abf3d8c6ef969e5500099351f7f991aa4",
         "4b6f01788b153802a9f0b9255538b72b986424fcaf7c19900f1a373c810526a8"},
        {{9u, 5u, 5u, 0u, 9u, 0u, 0u}, "Dash hardened ML_DSA_65_HASH256",
         "b7e75d5f3f53cdc224a44b199b6da30c2157aa56ab44a627508952993893ab4b",
         "7884ef2e778a4afa8ec357ab87bb31977e35eb126d857f31fca79fa547706b00",
         "98dcc2af6ee44fe4e075e0756e6140e1223a6dc88c01a34e255428cca4aa90d0", ""},
        {{9u, 1u, 5u, 0u, 5u, 1u, 2u}, "Dash hardened ML_DSA_65",
         "d3b67dc878a3fc9e3f88d7ab92ee88e04d5484f295e6c461211bce129a965c93",
         "41d86e1e8e0b0c8f920cbb0dafc78d94a06c5a374ec7434ff8509615514d3b29",
         "64ac73c532f3f4d3a159f8d044b9ef96a303944a8f28d38741156395984212d7", ""},
        {{9u, 1u, 5u, 6u, 5u, Id(0x11), Id(0x22)}, "Dash hardened ML_DSA_65",
         "b39114ef97b3ab52b18463583225a3448813cf9a2210456ee98ac648a392eb63",
         "c8fb05f7dfc57b1ddc8f688ad9221adbfb31538116abe76cc8f777fb2355ae0a",
         "a7076bc64f2cea2f754b1056c610b7825e51f08058d319b374bcc074e0ebc32d", ""},
        {{9u, 5u, 5u, 7u, 5u, Id(0x11), Id(0x33), 1u, 0u}, "Dash hardened ML_DSA_65",
         "004dd29fc29ea2c1e127c7ee95759ffde68437094937b7005f63d619d628c5da",
         "354efa9eac96b3459813e4d0f6a4ae703bb7245e6d0e78fce282d7a198a3d55a",
         "2ce804062e21acb2ebabc2d46c12f1573f0ab8e3936a29bab04ae989b9c1e2bb", ""},
        {{9u, 5u, 17u, 0u, 0u, 5u, 0u}, "Dash hardened ML_DSA_65",
         "3359c041efef0e3689cc4d8296fbc0ee6a812cf25bb9cc2cbb559ad28ef2e33e",
         "3e2ece81b15c38385dc9a55dfde6cc11c6939138b362ef5e0749e26427b93ff1",
         "95786fcab764d20373714b1c516c7f082b257ecbaf40bc0f04c7a90870f1fd26", ""},
        {{9u, 1u, 17u, 0u, 0u, 8u, 3u}, "Dash hardened SLH_DSA_SHA2_128S",
         "99cd172282a718e907af1f66ca238e56fbabb8b432bcd15fa43ab7b86a9739e9",
         "11e462d827f4d0b2f39d941579c4510126126a8bdb675606d4bf3de1eb8d44b4",
         "5bd08801124e983766b4c42fe75672266b5b1ebdb1c46fe798e7ceb64316d97f",
         "80a2dae70342f65f4cb22663168e30cdfe5840231acfb219123062c8bff11442"},
    };
    for (const auto& c : cases) {
        Node node{master};
        for (const auto& level : c.path) {
            if (const auto* index{std::get_if<uint32_t>(&level)}) {
                node = node.Child(*index);
            } else {
                node = node.Child256(std::get<1>(level));
            }
        }
        BOOST_CHECK_EQUAL(HexStr(node.Secret()), c.secret);
        BOOST_CHECK_EQUAL(HexStr(node.ChainCode()), c.chain_code);
        std::array<unsigned char, 32> key;
        wallet::hardened::LeafKey(node, c.tag, key);
        BOOST_CHECK_EQUAL(HexStr(key), c.private_key);
        if (c.public_key_sha256.empty()) continue;
        // dashcore-crypto's SLH-DSA key generation from a 32-byte seed (crypto/src/slh_dsa.rs)
        std::array<unsigned char, pqsig::SLHDSA_SEED_SIZE> slh_seed;
        wallet::hardened::HkdfSha256(key, "SLH-DSA-SHA2-128s", slh_seed);
        pqsig::SlhDsaSecKey seckey;
        pqsig::SlhDsaPubKey pubkey;
        BOOST_REQUIRE(pqsig::SlhDsaKeyGen(slh_seed, seckey, pubkey));
        unsigned char digest[CSHA256::OUTPUT_SIZE];
        CSHA256().Write(pubkey.data(), pubkey.size()).Finalize(digest);
        BOOST_CHECK_EQUAL(HexStr(digest), c.public_key_sha256);
    }
}

BOOST_AUTO_TEST_CASE(a_256_bit_child_is_not_the_32_bit_child_of_the_same_number)
{
    const Node master{Master()};
    std::array<unsigned char, 32> index{};
    index[31] = 5;
    const Node wide{master.Child256(index)};
    const Node narrow{master.Child(5)};
    BOOST_CHECK(HexStr(wide.Secret()) != HexStr(narrow.Secret()));
    BOOST_CHECK(HexStr(wide.ChainCode()) != HexStr(narrow.ChainCode()));
}

BOOST_AUTO_TEST_CASE(hkdf_rfc5869_case_3)
{
    // RFC 5869 A.3: SHA-256, empty salt and info, IKM 22 bytes of 0x0b, L = 42
    const std::vector<unsigned char> ikm(22, 0x0b);
    std::vector<unsigned char> okm(42);
    wallet::hardened::HkdfSha256(ikm, "", okm);
    BOOST_CHECK_EQUAL(HexStr(okm), "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8");
}

BOOST_AUTO_TEST_SUITE_END()

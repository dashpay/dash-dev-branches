# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

# Post-quantum signatures for masternode attestations: the three vendored C
# libraries and the C++ interface over them.

# ML-DSA-65 from mldsa-native, as one compilation unit. Its configuration is
# pqattest/mldsa65_config.h; the only external symbols are dash_mldsa65_*.
add_library(dash_mldsa65 STATIC EXCLUDE_FROM_ALL
  mldsa-native/mldsa/mldsa_native.c
)
target_compile_definitions(dash_mldsa65 PRIVATE "MLD_CONFIG_FILE=\"pqattest/mldsa65_config.h\"")
target_include_directories(dash_mldsa65 PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(dash_mldsa65 PRIVATE core_interface)
set_target_properties(dash_mldsa65 PROPERTIES EXPORT_COMPILE_COMMANDS OFF)

# XMSS from xmss-reference. xmss_shim/ supplies <openssl/sha.h> backed by
# Dash's SHA-2 and renames every external symbol to dash_xmss_*.
add_library(dash_xmss STATIC EXCLUDE_FROM_ALL
  xmss-reference/fips202.c
  xmss-reference/hash.c
  xmss-reference/hash_address.c
  xmss-reference/params.c
  xmss-reference/utils.c
  xmss-reference/wots.c
  xmss-reference/xmss_commons.c
  xmss-reference/xmss_core.c
  xmss_shim/shim.cpp
)
target_include_directories(dash_xmss BEFORE PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/xmss_shim)
target_compile_options(dash_xmss PRIVATE
  -include ${CMAKE_CURRENT_SOURCE_DIR}/xmss_shim/xmss_namespace.h
  -Wno-sign-compare
  -Wno-vla
  -Wno-stack-protector
)
target_link_libraries(dash_xmss
  PRIVATE
    core_interface
    bitcoin_crypto
    bitcoin_util
)
set_target_properties(dash_xmss PROPERTIES EXPORT_COMPILE_COMMANDS OFF)

# SLH-DSA from slhdsa-c, SHA-2 parameter sets only. slhdsa_shim/ renames every
# external symbol to dash_slh_*.
add_library(dash_slhdsa STATIC EXCLUDE_FROM_ALL
  slhdsa-c/sha2_256.c
  slhdsa-c/sha2_512.c
  slhdsa-c/slh_dsa.c
  slhdsa-c/slh_sha2.c
)
target_compile_options(dash_slhdsa PRIVATE
  -include ${CMAKE_CURRENT_SOURCE_DIR}/slhdsa_shim/slhdsa_namespace.h
)
target_link_libraries(dash_slhdsa PRIVATE core_interface)
set_target_properties(dash_slhdsa PROPERTIES
  C_STANDARD 99
  EXPORT_COMPILE_COMMANDS OFF
)

add_library(dash_pqattest STATIC EXCLUDE_FROM_ALL
  pqsig.cpp
)
target_link_libraries(dash_pqattest
  PRIVATE
    core_interface
    bitcoin_crypto
    dash_mldsa65
    dash_slhdsa
    dash_xmss
)

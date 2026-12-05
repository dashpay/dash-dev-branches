# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

# mldsa-native, vendored unmodified in src/pqattest/mldsa-native. Built as one
# compilation unit for ML-DSA-44; its configuration is src/pqsig/mldsa44_config.h
# and its only external symbols are dash_mldsa44_*.
add_library(dash_mldsa44 STATIC EXCLUDE_FROM_ALL
  ${PROJECT_SOURCE_DIR}/src/pqattest/mldsa-native/mldsa/mldsa_native.c
)
target_compile_definitions(dash_mldsa44 PRIVATE "MLD_CONFIG_FILE=\"pqsig/mldsa44_config.h\"")
target_include_directories(dash_mldsa44 PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(dash_mldsa44 PRIVATE core_interface)
set_target_properties(dash_mldsa44 PROPERTIES
  C_STANDARD 99
  EXPORT_COMPILE_COMMANDS OFF
)

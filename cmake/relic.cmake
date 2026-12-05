# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

# RELIC (src/relic) built for one curve, BLS24-509, on its portable C backend.
# Upstream configures the library with CMake options that end up in a generated
# relic_conf.h. Dash keeps that header in src/bls24/relic instead, the same for
# every host, so the sources are listed here and upstream's build is not used.

set(_relic_dir ${PROJECT_SOURCE_DIR}/src/relic)

set(_relic_sources
  ${_relic_dir}/src/relic_conf.c
  ${_relic_dir}/src/relic_core.c
  ${_relic_dir}/src/relic_err.c
  ${_relic_dir}/src/relic_util.c
  ${_relic_dir}/src/arch/relic_arch_none.c
  ${_relic_dir}/src/rand/relic_rand_core.c
  ${_relic_dir}/src/rand/relic_rand_call.c
)
foreach(_module bn dv fp fpx ep epx pp pc md)
  file(GLOB _module_sources ${_relic_dir}/src/${_module}/*.c)
  list(APPEND _relic_sources ${_module_sources})
endforeach()
foreach(_module bn fp fpx)
  file(GLOB _module_sources ${_relic_dir}/src/low/easy/relic_${_module}_*.c)
  list(APPEND _relic_sources ${_module_sources})
endforeach()

# Applies what every build of the RELIC sources needs.
function(dash_configure_relic target)
  target_include_directories(${target} SYSTEM
    PUBLIC
      $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/src/bls24/relic>
      $<BUILD_INTERFACE:${_relic_dir}/include>
      $<BUILD_INTERFACE:${_relic_dir}/include/low>
    PRIVATE
      ${_relic_dir}/src/tmpl
  )
  target_link_libraries(${target} PRIVATE core_interface)
  # The sources are upstream's and are not held to Dash's warning set.
  target_compile_options(${target} PRIVATE -w)
  set_target_properties(${target} PROPERTIES
    C_STANDARD 99
    C_STANDARD_REQUIRED ON
    C_EXTENSIONS ON
    EXPORT_COMPILE_COMMANDS OFF
  )
endfunction()

add_library(relic_bls24 STATIC EXCLUDE_FROM_ALL ${_relic_sources})
dash_configure_relic(relic_bls24)

# Upstream's own test programs, built against exactly the configuration that
# Dash uses. They are RELIC's known-answer and consistency tests for the field
# tower, the curve groups and the pairing.
option(BUILD_RELIC_TESTS "Build and register the vendored RELIC's own test programs." OFF)
if(BUILD_RELIC_TESTS)
  add_library(relic_bls24_tests_lib STATIC EXCLUDE_FROM_ALL
    ${_relic_sources}
    ${_relic_dir}/src/relic_test.c
  )
  dash_configure_relic(relic_bls24_tests_lib)
  target_compile_definitions(relic_bls24_tests_lib PUBLIC DASH_RELIC_TESTS)
  foreach(_test core bn dv fp fpx ep epx pp pc md)
    add_executable(relic_test_${_test} ${_relic_dir}/test/test_${_test}.c)
    target_link_libraries(relic_test_${_test} PRIVATE core_interface relic_bls24_tests_lib)
    target_compile_options(relic_test_${_test} PRIVATE -w)
    set_target_properties(relic_test_${_test} PROPERTIES EXPORT_COMPILE_COMMANDS OFF)
    add_test(NAME relic_${_test} COMMAND relic_test_${_test})
  endforeach()
endif()

unset(_relic_sources)
unset(_module_sources)

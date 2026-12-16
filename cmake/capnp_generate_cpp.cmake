# Copyright (c) The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

# mp_capnp_generate_cpp(TARGET target HEADERS_TARGET headers_target
#                       HEADERS headers_var SCHEMAS schema...)
#
# Generate C++ code from Cap'n Proto schemas, compile it into TARGET, and add a
# HEADERS_TARGET custom target that generates the headers without compiling
# anything, so targets that only need the headers (like lint tools) can depend
# on it. SCHEMAS paths are relative to the current source directory, and
# generated header paths are returned in HEADERS.
#
# This runs the same capnp command as capnp_generate_cpp() from Cap'n Proto's
# CapnProtoMacros.cmake, with one difference: generated .c++ files are listed
# as BYPRODUCTS instead of OUTPUTS. CMake attaches a custom command to every
# target that lists one of its OUTPUTS as a source, so with
# capnp_generate_cpp() the command would belong to both TARGET and
# HEADERS_TARGET. CMake 4.5 warns about that when the headers are installed,
# because its "install_prep/" targets need each installed generated file to be
# the output of a single target
# (https://github.com/bitcoin-core/libmultiprocess/issues/397). Here the
# command belongs only to HEADERS_TARGET, and TARGET depends on it.
#
# Unlike capnp_generate_cpp(), this ignores the optional CAPNPC_SRC_PREFIX,
# CAPNPC_IMPORT_DIRS and CAPNPC_FLAGS variables, which libmultiprocess does not
# use, and requires CAPNP_EXECUTABLE and CAPNPC_CXX_EXECUTABLE, which
# CapnProtoConfig.cmake sets. It can be replaced with capnp_generate_cpp() if
# Cap'n Proto ever supports this case
# (https://github.com/capnproto/capnproto/issues/582).
function(mp_capnp_generate_cpp)
  cmake_parse_arguments(PARSE_ARGV 0 "MCGC" "" "TARGET;HEADERS_TARGET;HEADERS" "SCHEMAS")
  set(sources "")
  set(headers "")
  foreach(schema IN LISTS MCGC_SCHEMAS)
    set(output_base "${CAPNPC_OUTPUT_DIR}/${schema}")
    add_custom_command(
      OUTPUT "${output_base}.h"
      BYPRODUCTS "${output_base}.c++"
      COMMAND "${CAPNP_EXECUTABLE}" compile
        -o "${CAPNPC_CXX_EXECUTABLE}:${CAPNPC_OUTPUT_DIR}"
        --src-prefix "${CMAKE_CURRENT_SOURCE_DIR}"
        -I "${CMAKE_CURRENT_SOURCE_DIR}"
        -I "${CAPNP_INCLUDE_DIRECTORY}"
        "${CMAKE_CURRENT_SOURCE_DIR}/${schema}"
      DEPENDS "${schema}"
      COMMENT "Compiling Cap'n Proto schema ${schema}"
      VERBATIM
    )
    list(APPEND sources "${output_base}.c++")
    list(APPEND headers "${output_base}.h")
  endforeach()
  set_source_files_properties(${sources} PROPERTIES SKIP_LINTING TRUE) # Ignored before cmake 3.27
  add_custom_target(${MCGC_HEADERS_TARGET} DEPENDS ${headers})
  target_sources(${MCGC_TARGET} PRIVATE ${sources})
  add_dependencies(${MCGC_TARGET} ${MCGC_HEADERS_TARGET})
  set(${MCGC_HEADERS} ${headers} PARENT_SCOPE)
endfunction()

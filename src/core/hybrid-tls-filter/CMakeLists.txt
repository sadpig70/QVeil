cmake_minimum_required(VERSION 3.20)
project(PqcHybridTlsFilter VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# ─── Dependencies ─────────────────────────────────────────────────────────────

# OpenSSL (for X25519 and HKDF)
find_package(OpenSSL 3.0 REQUIRED)

# liboqs (Open Quantum Safe library)
find_library(LIBOQS_LIB oqs HINTS /usr/local/lib /usr/lib)
find_path(LIBOQS_INCLUDE oqs/oqs.h HINTS /usr/local/include /usr/include)

if(NOT LIBOQS_LIB)
    message(WARNING "liboqs not found — PQC primitives will use stubs")
    set(LIBOQS_LIB "")
    add_compile_definitions(NO_LIBOQS)
endif()

# Rust FFI bridge (built via cargo)
# The Rust cdylib is expected at: target/release/libpqc_primitives_ffi.so
set(RUST_FFI_LIB "${CMAKE_SOURCE_DIR}/../../core/pqc-primitives/target/release/libpqc_primitives_ffi.so")
set(RUST_FFI_HEADER "${CMAKE_SOURCE_DIR}/ffi_bridge.h")

# ─── PQC Filter Library ───────────────────────────────────────────────────────

add_library(pqc_filter SHARED
    filter.cc
)

target_include_directories(pqc_filter PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${OPENSSL_INCLUDE_DIR}
    ${LIBOQS_INCLUDE}
)

target_link_libraries(pqc_filter PRIVATE
    OpenSSL::SSL
    OpenSSL::Crypto
    ${LIBOQS_LIB}
)

# Link Rust FFI bridge if it exists (built separately with cargo)
if(EXISTS "${RUST_FFI_LIB}")
    target_link_libraries(pqc_filter PRIVATE "${RUST_FFI_LIB}")
    message(STATUS "Rust FFI bridge found: ${RUST_FFI_LIB}")
else()
    message(WARNING "Rust FFI bridge not found at ${RUST_FFI_LIB}")
    message(WARNING "Build the Rust crate first: cargo build --release -p pqc-primitives")
endif()

set_target_properties(pqc_filter PROPERTIES
    OUTPUT_NAME "pqc_filter"
    SOVERSION 0
    VERSION 0.1.0
)

# ─── Install ──────────────────────────────────────────────────────────────────

install(TARGETS pqc_filter
    LIBRARY DESTINATION lib
    RUNTIME DESTINATION bin
)

install(FILES filter.h ffi_bridge.h
    DESTINATION include/pqc-filter
)

# ─── Tests ────────────────────────────────────────────────────────────────────

enable_testing()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/filter_test.cc")
    find_package(GTest QUIET)
    if(GTest_FOUND)
        add_executable(pqc_filter_test filter_test.cc)
        target_link_libraries(pqc_filter_test PRIVATE
            pqc_filter GTest::gtest_main)
        add_test(NAME PqcFilterTest COMMAND pqc_filter_test)
    endif()
endif()

# ─── Summary ──────────────────────────────────────────────────────────────────

message(STATUS "PQC Hybrid TLS Filter configuration:")
message(STATUS "  OpenSSL: ${OPENSSL_VERSION}")
message(STATUS "  liboqs: ${LIBOQS_LIB}")
message(STATUS "  Rust FFI: ${RUST_FFI_LIB}")

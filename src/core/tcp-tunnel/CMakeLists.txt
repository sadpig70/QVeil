cmake_minimum_required(VERSION 3.20)
project(QVeilTcpTunnel VERSION 0.3.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# ─── Dependencies ─────────────────────────────────────────────────────────────

find_package(OpenSSL 3.0 REQUIRED)

# liboqs (Open Quantum Safe library) — used by the upstream HybridKexEngine.
find_library(LIBOQS_LIB oqs HINTS /usr/local/lib /usr/lib)
find_path(LIBOQS_INCLUDE oqs/oqs.h HINTS /usr/local/include /usr/include)

if(NOT LIBOQS_LIB)
    message(WARNING "liboqs not found — PQC primitives will use stubs")
    set(LIBOQS_LIB "")
    add_compile_definitions(NO_LIBOQS)
endif()

# Pull in sibling hybrid-tls-filter so we can call HybridKexEngine.
set(HYBRID_FILTER_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../hybrid-tls-filter")

# ─── Library ──────────────────────────────────────────────────────────────────

add_library(qveil_tcp_tunnel SHARED
    tcp_pqc_filter.cc
    protocol_detector.cc
    starttls_handler.cc
    # Reuse the existing engine implementation by source-include — avoids
    # publishing it as a separate shared library while keeping link sizes small.
    ${HYBRID_FILTER_DIR}/filter.cc
)

target_include_directories(qveil_tcp_tunnel PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${HYBRID_FILTER_DIR}
    ${OPENSSL_INCLUDE_DIR}
    ${LIBOQS_INCLUDE}
)

target_link_libraries(qveil_tcp_tunnel PRIVATE
    OpenSSL::SSL
    OpenSSL::Crypto
    ${LIBOQS_LIB}
)

set_target_properties(qveil_tcp_tunnel PROPERTIES
    OUTPUT_NAME "qveil_tcp_tunnel"
    SOVERSION 0
    VERSION 0.3.0
)

# ─── Install ──────────────────────────────────────────────────────────────────

install(TARGETS qveil_tcp_tunnel
    LIBRARY DESTINATION lib
    RUNTIME DESTINATION bin
)

install(FILES
    tcp_pqc_filter.h
    protocol_detector.h
    starttls_handler.h
    DESTINATION include/qveil/tcp-tunnel
)

# ─── Tests ────────────────────────────────────────────────────────────────────

enable_testing()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tcp_pqc_filter_test.cc")
    find_package(GTest QUIET)
    if(GTest_FOUND)
        add_executable(tcp_pqc_filter_test tcp_pqc_filter_test.cc)
        target_link_libraries(tcp_pqc_filter_test PRIVATE
            qveil_tcp_tunnel GTest::gtest_main)
        add_test(NAME TcpPqcFilterTest COMMAND tcp_pqc_filter_test)
    endif()
endif()

message(STATUS "QVeil TCP tunnel configuration:")
message(STATUS "  OpenSSL: ${OPENSSL_VERSION}")
message(STATUS "  liboqs: ${LIBOQS_LIB}")
message(STATUS "  hybrid-tls-filter dir: ${HYBRID_FILTER_DIR}")

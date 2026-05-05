# Bazel BUILD file for the PQC Hybrid TLS Envoy Filter
# Builds: pqc_filter.so (Envoy transport socket filter)

load("@rules_cc//cc:defs.bzl", "cc_library", "cc_binary", "cc_test")
load("@rules_rust//rust:defs.bzl", "rust_library", "rust_shared_library")

# ─── Rust FFI Bridge (pqc-primitives) ────────────────────────────────────────

rust_shared_library(
    name = "pqc_primitives_ffi",
    srcs = ["ffi_bridge.rs"],
    deps = ["//src/core/pqc-primitives:pqc_primitives"],
    edition = "2021",
    crate_name = "pqc_primitives_ffi",
    visibility = ["//visibility:public"],
)

# ─── PQC Filter C++ Library ───────────────────────────────────────────────────

cc_library(
    name = "pqc_filter_lib",
    srcs = ["filter.cc"],
    hdrs = ["filter.h", "ffi_bridge.h"],
    copts = [
        "-std=c++17",
        "-Wall",
        "-Wextra",
        "-O2",
        # OQS include path (assumes liboqs installed or vendored)
        "-I/usr/local/include",
    ],
    deps = [
        ":pqc_primitives_ffi",
        "@envoy_api//envoy/network/transport_socket:pkg",
        "@envoy_api//envoy/ssl/context:pkg",
        "@boringssl//:ssl",
        "@boringssl//:crypto",
    ],
    linkopts = [
        # Link against liboqs (open quantum safe library)
        "-loqs",
        # Link against the Rust FFI bridge shared library
        "-L$(location :pqc_primitives_ffi)",
        "-lpqc_primitives_ffi",
        # Standard libs
        "-ldl",
        "-lpthread",
    ],
    visibility = ["//visibility:public"],
)

# ─── Shared Library Target ────────────────────────────────────────────────────

cc_binary(
    name = "pqc_filter.so",
    deps = [":pqc_filter_lib"],
    linkshared = True,
    linkstatic = False,
    visibility = ["//visibility:public"],
)

# ─── Unit Tests ───────────────────────────────────────────────────────────────

cc_test(
    name = "pqc_filter_test",
    srcs = ["filter_test.cc"],
    deps = [
        ":pqc_filter_lib",
        "@com_google_googletest//:gtest_main",
    ],
    size = "small",
)

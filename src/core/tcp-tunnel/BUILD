# Bazel BUILD file for the QVeil TCP tunnel L4 PQC filter.
# Builds: tcp_pqc_filter.so (Envoy network filter)

load("@rules_cc//cc:defs.bzl", "cc_library", "cc_binary", "cc_test")

# ─── Protocol Detector ────────────────────────────────────────────────────────

cc_library(
    name = "protocol_detector",
    srcs = ["protocol_detector.cc"],
    hdrs = ["protocol_detector.h"],
    copts = [
        "-std=c++17",
        "-Wall",
        "-Wextra",
        "-O2",
    ],
    visibility = ["//visibility:public"],
)

# ─── STARTTLS Handler ─────────────────────────────────────────────────────────

cc_library(
    name = "starttls_handler",
    srcs = ["starttls_handler.cc"],
    hdrs = ["starttls_handler.h"],
    copts = [
        "-std=c++17",
        "-Wall",
        "-Wextra",
        "-O2",
    ],
    deps = [
        ":protocol_detector",
        "@envoy_api//envoy/buffer:pkg",
    ],
    visibility = ["//visibility:public"],
)

# ─── L4 PQC Filter ────────────────────────────────────────────────────────────

cc_library(
    name = "tcp_pqc_filter_lib",
    srcs = ["tcp_pqc_filter.cc"],
    hdrs = ["tcp_pqc_filter.h"],
    copts = [
        "-std=c++17",
        "-Wall",
        "-Wextra",
        "-O2",
        "-I/usr/local/include",
    ],
    deps = [
        ":protocol_detector",
        ":starttls_handler",
        # Reuse HybridKexEngine from the existing L7 filter.
        "//src/core/hybrid-tls-filter:pqc_filter_lib",
        "@envoy_api//envoy/network:pkg",
        "@envoy_api//envoy/buffer:pkg",
        "@boringssl//:ssl",
        "@boringssl//:crypto",
    ],
    linkopts = [
        "-loqs",
        "-ldl",
        "-lpthread",
    ],
    visibility = ["//visibility:public"],
)

cc_binary(
    name = "tcp_pqc_filter.so",
    deps = [":tcp_pqc_filter_lib"],
    linkshared = True,
    linkstatic = False,
    visibility = ["//visibility:public"],
)

# ─── Unit Tests ───────────────────────────────────────────────────────────────

cc_test(
    name = "tcp_pqc_filter_test",
    srcs = ["tcp_pqc_filter_test.cc"],
    deps = [
        ":tcp_pqc_filter_lib",
        "@com_google_googletest//:gtest_main",
    ],
    size = "small",
)

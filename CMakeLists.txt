cmake_minimum_required(VERSION 3.15)
project(http_bridge)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
# Default to Debug for local dev, but let packaging pass -DCMAKE_BUILD_TYPE=Release.
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Debug)
endif()

find_package(PkgConfig REQUIRED)
find_package(Threads REQUIRED)
find_package(gRPC CONFIG REQUIRED)
# Module mode: Fedora ships no ProtobufConfig.cmake; the module still provides
# the protobuf::libprotobuf target.
find_package(Protobuf REQUIRED)
find_package(Poco COMPONENTS Foundation Util Net NetSSL Crypto JSON REQUIRED)
# zlib: CRC-32 for the folder-archive stream (zip_stream.h). Already in the
# process through gRPC; declared because the bridge now calls it directly.
find_package(ZLIB REQUIRED)

# OpenLDAP. Fedora's openldap-devel ships no pkg-config (.pc) file, so locate
# the headers and the ldap/lber libraries directly.
find_path(LDAP_INCLUDE_DIR ldap.h)
find_library(LDAP_LIBRARY NAMES ldap)
find_library(LBER_LIBRARY NAMES lber)
if(NOT LDAP_INCLUDE_DIR OR NOT LDAP_LIBRARY)
    message(FATAL_ERROR "OpenLDAP development files not found (install openldap-devel)")
endif()
set(LDAP_LIBRARIES ${LDAP_LIBRARY} ${LBER_LIBRARY})

include_directories(${CMAKE_CURRENT_SOURCE_DIR}/include)
include_directories(${LDAP_INCLUDE_DIR})

# Generate gRPC/protobuf code from the canonical proto.
set(proto_path ${CMAKE_CURRENT_SOURCE_DIR}/proto)
set(proto_file ${proto_path}/fileservice.proto)
set(proto_srcs_dir ${CMAKE_CURRENT_BINARY_DIR}/proto/src)
set(proto_hdrs_dir ${CMAKE_CURRENT_BINARY_DIR}/proto/include)
file(MAKE_DIRECTORY ${proto_srcs_dir})
file(MAKE_DIRECTORY ${proto_hdrs_dir})
add_custom_command(
    OUTPUT ${proto_srcs_dir}/fileservice.pb.cc ${proto_hdrs_dir}/fileservice.pb.h
           ${proto_srcs_dir}/fileservice.grpc.pb.cc ${proto_hdrs_dir}/fileservice.grpc.pb.h
    COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/generate_grpc.sh
    WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
    DEPENDS ${proto_file}
    COMMENT "Generating gRPC code for FileService"
)
include_directories(${proto_hdrs_dir})
set(PROTO_SRCS
    ${proto_srcs_dir}/fileservice.pb.cc
    ${proto_srcs_dir}/fileservice.grpc.pb.cc
)

add_executable(http_bridge
    src/main.cpp
    src/http_server.cpp
    src/http_client.cpp
    src/oauth_provider.cpp
    src/oidc_verify.cpp
    src/assertion_verify.cpp
    src/grpc_client_wrapper.cpp
    src/ldap_authenticator.cpp
    src/audit_publisher.cpp
    src/session_store.cpp
    src/token_denylist.cpp
    src/utils.cpp
    ${PROTO_SRCS}
)

target_link_libraries(http_bridge
    gRPC::grpc++
    gRPC::grpc
    protobuf::libprotobuf
    Poco::Net
    Poco::NetSSL
    Poco::Crypto
    Poco::Util
    Poco::JSON
    Poco::Foundation
    ${LDAP_LIBRARIES}
    ZLIB::ZLIB
    Threads::Threads
)

# Optional hiredis for durable audit emission (login_success/login_failure ->
# fileengine:audit). Without it the audit publisher compiles as a no-op, so the
# bridge still builds. Mirrors file_engine_core's FILEENGINE_ENABLE_EVENTS block.
find_library(HIREDIS_LIB hiredis)
find_path(HIREDIS_INC hiredis/hiredis.h)
if(HIREDIS_LIB AND HIREDIS_INC)
    target_compile_definitions(http_bridge PRIVATE HTTPBRIDGE_HAS_HIREDIS=1)
    target_include_directories(http_bridge PRIVATE ${HIREDIS_INC})
    target_link_libraries(http_bridge ${HIREDIS_LIB})
    message(STATUS "http_bridge audit emission ENABLED (hiredis: ${HIREDIS_LIB})")
else()
    message(WARNING "hiredis not found; http_bridge audit emission compiled out")
endif()

# Install the binary (packaging renames it to fileengine-http-bridge).
install(TARGETS http_bridge RUNTIME DESTINATION bin)

# ---------------------------------------------------------------------------
# Unit tests (CTest)
# ---------------------------------------------------------------------------
enable_testing()
find_package(GTest REQUIRED)

# gtest suite over the pure utilities in src/utils.cpp (tenant parsing, string
# helpers, URL codec, RFC 2617 Digest helpers). These need no gRPC/LDAP, so the
# target links only utils.cpp + Poco::Foundation.
add_executable(http_tests
    tests/test_main.cpp
    tests/test_utils.cpp
    tests/test_cors.cpp
    tests/test_replay_guard.cpp
    tests/test_integration_status.cpp
    src/utils.cpp
)
target_include_directories(http_tests PRIVATE include)
target_link_libraries(http_tests
    Poco::Foundation
    Threads::Threads
    GTest::gtest
)
add_test(NAME http_tests COMMAND http_tests)

# --- header-only failover circuit-breaker ---
add_executable(failover_tests tests/test_failover.cpp)
target_include_directories(failover_tests PRIVATE include)
target_compile_features(failover_tests PRIVATE cxx_std_17)
add_test(NAME failover_tests COMMAND failover_tests)

# --- forward-only ZIP writer (zip_stream.h): pure, no Poco/gRPC ---
# tests/check_zip_stream.sh additionally runs independent readers (Python
# zipfile, Info-ZIP) over the archives these tests produce.
add_executable(zip_tests tests/test_main.cpp tests/test_zip_stream.cpp)
target_include_directories(zip_tests PRIVATE include)
target_compile_features(zip_tests PRIVATE cxx_std_17)
target_link_libraries(zip_tests ZLIB::ZLIB Threads::Threads GTest::gtest)
add_test(NAME zip_tests COMMAND zip_tests)

# --- security regression suite over the header-only HS256 JWT (jwt.h) ---
# Header-only: links only Poco (JSON/Foundation) + OpenSSL (HMAC) + GTest.
add_executable(security_tests tests/test_main.cpp tests/test_security.cpp tests/test_service_claims.cpp tests/test_sso_handoff.cpp tests/test_tenant_role_policy.cpp tests/test_token_roles.cpp tests/test_tenant_state_policy.cpp tests/test_ticket_claims.cpp tests/test_range_response.cpp tests/test_service_key_policy.cpp tests/test_archive_selection.cpp)
target_include_directories(security_tests PRIVATE include)
target_compile_features(security_tests PRIVATE cxx_std_17)
target_link_libraries(security_tests
    Poco::JSON
    Poco::Net         # Poco::Net::IPAddress for client_ip.h (trusted-proxy resolution)
    Poco::Crypto      # transitively links OpenSSL libcrypto for jwt.h's HMAC()
    Poco::Foundation
    Threads::Threads
    GTest::gtest
)
add_test(NAME security_tests COMMAND security_tests)

# --- revoked-token denylist (jti) suite ---
# Built WITHOUT hiredis on purpose: the tests inject the store, so what is
# exercised is the caching and the fail-closed policy — the parts that decide
# whether a signed-out token is still honoured — rather than the Redis client.
add_executable(denylist_tests tests/test_main.cpp tests/test_token_denylist.cpp
    tests/test_user_revocation.cpp src/token_denylist.cpp)
target_include_directories(denylist_tests PRIVATE include)
target_compile_features(denylist_tests PRIVATE cxx_std_17)
target_link_libraries(denylist_tests
    Poco::JSON        # user_revocation.h reads iat/sub from verified claims
    Poco::Foundation
    Threads::Threads
    GTest::gtest
)
add_test(NAME denylist_tests COMMAND denylist_tests)

# --- OIDC id_token (RS256 / JWKS) verification suite ---
add_executable(oidc_tests tests/test_main.cpp tests/test_oidc_verify.cpp src/oidc_verify.cpp)
target_include_directories(oidc_tests PRIVATE include)
target_compile_features(oidc_tests PRIVATE cxx_std_17)
target_link_libraries(oidc_tests
    Poco::JSON
    Poco::Crypto      # OpenSSL EVP/RSA for id_token signature verification
    Poco::Foundation
    Threads::Threads
    GTest::gtest
)
add_test(NAME oidc_tests COMMAND oidc_tests)

# --- integration-assertion (RFC 7523; RS256/ES256 vs imported PEM key) suite ---
add_executable(assertion_tests tests/test_main.cpp tests/test_assertion_verify.cpp src/assertion_verify.cpp)
target_include_directories(assertion_tests PRIVATE include)
target_compile_features(assertion_tests PRIVATE cxx_std_17)
target_link_libraries(assertion_tests
    Poco::JSON
    Poco::Crypto      # OpenSSL EVP/RSA/ECDSA for assertion signature verification
    Poco::Foundation
    Threads::Threads
    GTest::gtest
)
add_test(NAME assertion_tests COMMAND assertion_tests)

# ---------------------------------------------------------------------------
# Seeded random-input fuzzing of the pure input boundaries (tests/test_fuzz.cpp).
# Bounded and reproducible: FUZZ_ITERATIONS (default 200 per target) and
# FUZZ_SEED (default 20261230) — printed per target and in every failure.
add_executable(fuzz_tests tests/test_main.cpp tests/test_fuzz.cpp src/utils.cpp)
target_include_directories(fuzz_tests PRIVATE include)
target_compile_features(fuzz_tests PRIVATE cxx_std_17)
target_link_libraries(fuzz_tests
    Poco::JSON
    Poco::Net
    Poco::Crypto
    Poco::Foundation
    ZLIB::ZLIB
    Threads::Threads
    GTest::gtest
)
add_test(NAME fuzz_tests COMMAND fuzz_tests)
# Pinned product defects: DISABLED_KnownBug_* tests run here and are EXPECTED to
# fail. When the defect is fixed the test passes, this entry fails, and the pin
# must be turned into an ordinary test (drop DISABLED_ and this entry).
add_test(NAME known_bug_url_decode_invalid_escape
         COMMAND fuzz_tests --gtest_also_run_disabled_tests
                 --gtest_filter=Fuzz.DISABLED_KnownBug_UrlDecodeInventsBytesForInvalidEscapes)
set_tests_properties(known_bug_url_decode_invalid_escape PROPERTIES WILL_FAIL TRUE LABELS "known_bug")
add_test(NAME known_bug_cidr_prefix_wraps
         COMMAND fuzz_tests --gtest_also_run_disabled_tests
                 --gtest_filter=Fuzz.DISABLED_KnownBug_CidrPrefixWrapsModulo2To32)
set_tests_properties(known_bug_cidr_prefix_wraps PROPERTIES WILL_FAIL TRUE LABELS "known_bug")
add_test(NAME known_bug_zip_long_path
         COMMAND fuzz_tests --gtest_also_run_disabled_tests
                 --gtest_filter=Fuzz.DISABLED_KnownBug_ZipEntryPathOver65535BytesCorruptsTheArchive)
set_tests_properties(known_bug_zip_long_path PROPERTIES WILL_FAIL TRUE LABELS "known_bug")

# ---------------------------------------------------------------------------
# Service-token coverage: asserts that every outbound gRPC ClientContext in the
# client wrapper attaches the service credential. Hermetic — it reads the source
# rather than making a call, because the failure it guards against (a streaming
# call site that builds its own context and skips the token) is invisible to a
# unit suite with no core to talk to, and cost a round of "previews return 500
# and nothing else does" to find.
add_executable(service_token_tests tests/test_main.cpp tests/test_service_token_coverage.cpp)
target_include_directories(service_token_tests PRIVATE include)
target_compile_features(service_token_tests PRIVATE cxx_std_17)
target_compile_definitions(service_token_tests PRIVATE
    GRPC_CLIENT_WRAPPER_SOURCE="${CMAKE_CURRENT_SOURCE_DIR}/src/grpc_client_wrapper.cpp")
target_link_libraries(service_token_tests
    Threads::Threads
    GTest::gtest
)
add_test(NAME service_token_tests COMMAND service_token_tests)

# ---------------------------------------------------------------------------
# Load stress: does the service survive traffic beyond its worker count without
# crashing or soft-locking?
#
# Labelled `stress` because it needs the stack up, and excluded from a default
# `ctest` run for the same reason: run it with `ctest -L stress`.
#
# The point is the RATIO, not the volume — the harness is pointed at a service
# whose pool has been shrunk so ordinary traffic overwhelms it:
#
#   HTTP_THREAD_POOL=2 ./build/http_bridge &
#   ctest -L stress
#
# That is what surfaced the behaviour this suite now guards: past its accept
# queue the bridge used to drop connections at the TCP level, giving clients a
# reset they could not tell from a network fault. It now answers 503 + Retry-After.
add_test(NAME load_stress
         COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/tests/load_stress.py
                 --target http --requests 200 --concurrency 32)
set_tests_properties(load_stress PROPERTIES LABELS "stress" TIMEOUT 600 SKIP_RETURN_CODE 77)

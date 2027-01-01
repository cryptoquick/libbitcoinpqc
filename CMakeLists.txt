cmake_minimum_required(VERSION 3.14)
project(libbitcoinpqc C)

include(FetchContent)
find_package(Threads REQUIRED)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Set version
set(BITCOINPQC_VERSION_MAJOR 0)
set(BITCOINPQC_VERSION_MINOR 6)
set(BITCOINPQC_VERSION_PATCH 0)

# Library output settings
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

# ML-DSA-44 (Dilithium) source files
set(ML_DSA_SOURCES
    dilithium/ref/sign.c
    dilithium/ref/packing.c
    dilithium/ref/polyvec.c
    dilithium/ref/poly.c
    dilithium/ref/ntt.c
    dilithium/ref/reduce.c
    dilithium/ref/rounding.c
    dilithium/ref/fips202.c
    dilithium/ref/symmetric-shake.c
)

# SLH-DSA-SHA2-128s (SPHINCS+) source files
set(SLH_DSA_SOURCES
    sphincsplus/ref/address.c
    sphincsplus/ref/fors.c
    sphincsplus/ref/hash_sha2.c
    sphincsplus/ref/merkle.c
    sphincsplus/ref/sign.c
    sphincsplus/ref/thash_sha2_simple.c
    sphincsplus/ref/utils.c
    sphincsplus/ref/utilsx1.c
    sphincsplus/ref/wots.c
    sphincsplus/ref/wotsx1.c
    sphincsplus/ref/sha2.c
)

# libsecp256k1 (BIP 340 Schnorr + x-only keys)
# Keep in sync with flake.nix secp256k1 input (currently v0.8.0).
FetchContent_Declare(
    secp256k1
    GIT_REPOSITORY https://github.com/bitcoin-core/secp256k1.git
    GIT_TAG v0.8.0
)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(SECP256K1_ENABLE_MODULE_SCHNORRSIG ON CACHE BOOL "" FORCE)
set(SECP256K1_ENABLE_MODULE_EXTRAKEYS ON CACHE BOOL "" FORCE)
set(SECP256K1_ENABLE_MODULE_SILENTPAYMENTS ON CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_BENCHMARK OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_EXHAUSTIVE_TESTS OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_CTIME_TESTS OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
# Pin ecmult settings so stale build/ caches (legacy "AUTO") cannot break reconfigure.
set(SECP256K1_ECMULT_WINDOW_SIZE 15 CACHE STRING "" FORCE)
set(SECP256K1_ECMULT_GEN_KB 86 CACHE STRING "" FORCE)
FetchContent_MakeAvailable(secp256k1)

# Hide our TUs after FetchContent so secp256k1 keeps its own visibility.
set(CMAKE_C_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)

install(TARGETS secp256k1
    ARCHIVE DESTINATION lib
    LIBRARY DESTINATION lib
    RUNTIME DESTINATION bin
)

# libbitcoinpqc source files
set(BITCOINPQC_SOURCES
    src/bitcoinpqc.c
    src/secp256k1_schnorr.c
    src/ml_dsa/utils.c
    src/ml_dsa/keygen.c
    src/ml_dsa/sign.c
    src/ml_dsa/verify.c
    src/slh_dsa/utils.c
    src/slh_dsa/keygen.c
    src/slh_dsa/sign.c
    src/slh_dsa/verify.c
    src/slh_dsa/external_message.c
)

set(ALL_SOURCES
    ${BITCOINPQC_SOURCES}
    ${ML_DSA_SOURCES}
    ${SLH_DSA_SOURCES}
)

# Prefix SPHINCS+ crypto_sign_* and leftover SHA-2 helpers without rewriting vendored bodies.
set(SPX_NAMESPACE_SOURCES
    ${SLH_DSA_SOURCES}
    src/slh_dsa/utils.c
    src/slh_dsa/keygen.c
    src/slh_dsa/sign.c
    src/slh_dsa/verify.c
    src/slh_dsa/external_message.c
)
set(SPX_NAMESPACE_HEADER "${CMAKE_CURRENT_SOURCE_DIR}/src/spx_namespace.h")
if(MSVC)
    set_property(SOURCE ${SPX_NAMESPACE_SOURCES} APPEND PROPERTY
        COMPILE_OPTIONS "/FI${SPX_NAMESPACE_HEADER}")
else()
    set_property(SOURCE ${SPX_NAMESPACE_SOURCES} APPEND PROPERTY
        COMPILE_OPTIONS "-include" "${SPX_NAMESPACE_HEADER}")
endif()

# Helper to apply common settings to a target
function(configure_target target)
    # Set include directories for the target
    target_include_directories(${target} PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${CMAKE_CURRENT_SOURCE_DIR}/dilithium/ref
        ${CMAKE_CURRENT_SOURCE_DIR}/sphincsplus/ref
    )
    target_link_libraries(${target} PUBLIC secp256k1 Threads::Threads)
    # The production library receives all entropy through explicit API inputs.
    # Exclude vendored entry points that source randomness through randombytes().
    target_compile_definitions(${target} PRIVATE
        DILITHIUM_MODE=2
        PARAMS=sphincs-sha2-128s
        LIBBITCOINPQC_EXPLICIT_ENTROPY=1
    )
endfunction()

# Define the static library targets
add_library(bitcoinpqc STATIC ${ALL_SOURCES})
configure_target(bitcoinpqc)

# Define the shared object target
add_library(bitcoinpqc_shared SHARED ${ALL_SOURCES})
configure_target(bitcoinpqc_shared)
set_target_properties(bitcoinpqc bitcoinpqc_shared PROPERTIES
    C_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
)
set_target_properties(bitcoinpqc_shared PROPERTIES
    OUTPUT_NAME bitcoinpqc
    ARCHIVE_OUTPUT_NAME bitcoinpqc_import
)
target_compile_definitions(bitcoinpqc_shared
    PRIVATE BITCOIN_PQC_BUILD_SHARED
    INTERFACE BITCOIN_PQC_USE_DLL
)
if(APPLE)
    set(BITCOINPQC_EXPORTED_SYMBOLS "${CMAKE_CURRENT_SOURCE_DIR}/cmake/libbitcoinpqc.exported_symbols")
    target_link_options(bitcoinpqc_shared PRIVATE
        "LINKER:-exported_symbols_list,${BITCOINPQC_EXPORTED_SYMBOLS}")
    set_property(TARGET bitcoinpqc_shared APPEND PROPERTY LINK_DEPENDS
        "${BITCOINPQC_EXPORTED_SYMBOLS}")
elseif(UNIX)
    set(BITCOINPQC_VERSION_SCRIPT "${CMAKE_CURRENT_SOURCE_DIR}/cmake/libbitcoinpqc.version")
    target_link_options(bitcoinpqc_shared PRIVATE
        "LINKER:--version-script=${BITCOINPQC_VERSION_SCRIPT}")
    set_property(TARGET bitcoinpqc_shared APPEND PROPERTY LINK_DEPENDS
        "${BITCOINPQC_VERSION_SCRIPT}")
endif()


# Configure install paths
install(TARGETS bitcoinpqc bitcoinpqc_shared
    ARCHIVE DESTINATION lib
    LIBRARY DESTINATION lib
    RUNTIME DESTINATION bin
)

install(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/include/
    DESTINATION include
    FILES_MATCHING PATTERN "*.h"
)

# Optional examples and tests
option(BUILD_EXAMPLES "Build example programs" OFF)
option(BUILD_TESTS "Build and register CTest targets" ON)

if(BUILD_EXAMPLES)
    add_executable(entropy_demo examples/entropy_demo.c)
    target_link_libraries(entropy_demo PRIVATE bitcoinpqc)
    target_include_directories(entropy_demo PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
endif()

if(BUILD_TESTS)
    enable_testing()

    add_executable(slh_dsa_sha2_test tests/slh_dsa_sha2_test.c)
    target_link_libraries(slh_dsa_sha2_test PRIVATE bitcoinpqc)
    target_include_directories(slh_dsa_sha2_test PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
    )

    add_test(NAME slh_dsa_sha2_api COMMAND slh_dsa_sha2_test)

    add_executable(slh_dsa_sha2_openssl tests/slh_dsa_sha2_openssl.c)
    target_link_libraries(slh_dsa_sha2_openssl PRIVATE bitcoinpqc)
    target_include_directories(slh_dsa_sha2_openssl PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
    )
    add_test(NAME slh_dsa_sha2_openssl COMMAND slh_dsa_sha2_openssl)

    add_executable(slh_dsa_sha2_acvp tests/slh_dsa_sha2_acvp.c)
    target_link_libraries(slh_dsa_sha2_acvp PRIVATE bitcoinpqc)
    target_include_directories(slh_dsa_sha2_acvp PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
    )
    add_test(NAME slh_dsa_sha2_acvp COMMAND slh_dsa_sha2_acvp)

    add_executable(slh_dsa_sha2_128s_context tests/slh_dsa_sha2_128s_context.c)
    target_link_libraries(slh_dsa_sha2_128s_context PRIVATE bitcoinpqc)
    target_include_directories(slh_dsa_sha2_128s_context PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
    )
    add_test(NAME slh_dsa_sha2_128s_context COMMAND slh_dsa_sha2_128s_context)

    # The other group owns tests/ml_dsa_44_openssl.c.
    add_executable(ml_dsa_44_openssl tests/ml_dsa_44_openssl.c)
    target_link_libraries(ml_dsa_44_openssl PRIVATE bitcoinpqc)
    target_include_directories(ml_dsa_44_openssl PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
    )
    add_test(NAME ml_dsa_44_openssl COMMAND ml_dsa_44_openssl)

    add_executable(ml_dsa_44_acvp tests/ml_dsa_44_acvp.c)
    target_link_libraries(ml_dsa_44_acvp PRIVATE bitcoinpqc)
    target_include_directories(ml_dsa_44_acvp PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
    )
    add_test(NAME ml_dsa_44_acvp COMMAND ml_dsa_44_acvp)

    add_executable(ml_dsa_44_context tests/ml_dsa_44_context.c)
    target_link_libraries(ml_dsa_44_context PRIVATE bitcoinpqc)
    target_include_directories(ml_dsa_44_context PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
    )
    add_test(NAME ml_dsa_44_context COMMAND ml_dsa_44_context)

    add_executable(secp256k1_schnorr_test tests/secp256k1_schnorr_test.c)
    target_link_libraries(secp256k1_schnorr_test PRIVATE bitcoinpqc)
    target_include_directories(secp256k1_schnorr_test PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
    )
    add_test(NAME secp256k1_schnorr_e2e COMMAND secp256k1_schnorr_test)

    add_executable(ml_dsa_44_test tests/ml_dsa_44_test.c)
    target_link_libraries(ml_dsa_44_test PRIVATE bitcoinpqc)
    target_include_directories(ml_dsa_44_test PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
    )
    add_test(NAME ml_dsa_44_e2e COMMAND ml_dsa_44_test)

    add_executable(rng_isolation_test tests/rng_isolation_test.c)
    target_link_libraries(rng_isolation_test PRIVATE bitcoinpqc)
    target_include_directories(rng_isolation_test PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
    )
    add_test(NAME rng_isolation COMMAND rng_isolation_test)

    add_executable(c_api_safety_test tests/c_api_safety_test.c)
    target_link_libraries(c_api_safety_test PRIVATE bitcoinpqc)
    target_include_directories(c_api_safety_test PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    add_test(NAME c_api_safety COMMAND c_api_safety_test)

    add_executable(symbol_export_macho_parser_test
        tests/symbol_export_macho_parser_test.c
        tests/symbol_export_nm.c)
    target_include_directories(symbol_export_macho_parser_test PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tests)
    add_test(NAME symbol_export_macho_parser_valid
        COMMAND symbol_export_macho_parser_test --valid)
    add_test(NAME symbol_export_macho_parser_invalid
        COMMAND symbol_export_macho_parser_test --invalid)

    if(UNIX)
        find_program(BITCOINPQC_NM nm)
        if(NOT BITCOINPQC_NM)
            message(FATAL_ERROR "nm is required for symbol_exports")
        endif()
        if(APPLE)
            set(BITCOINPQC_NM_FORMAT_VALUE 1)
            set(BITCOINPQC_NM_DSO_ARGS_VALUE "-gU")
            set(BITCOINPQC_NM_ARCHIVE_ARGS_VALUE "-U")
        else()
            set(BITCOINPQC_NM_FORMAT_VALUE 0)
            set(BITCOINPQC_NM_DSO_ARGS_VALUE "-D --defined-only")
            set(BITCOINPQC_NM_ARCHIVE_ARGS_VALUE "--defined-only")
        endif()
        add_executable(symbol_export_test
            tests/symbol_export_test.c
            tests/symbol_export_nm.c)
        add_dependencies(symbol_export_test bitcoinpqc bitcoinpqc_shared)
        target_include_directories(symbol_export_test PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/tests)
        target_compile_definitions(symbol_export_test PRIVATE
            "BITCOINPQC_SHARED_LIB=\"$<TARGET_FILE:bitcoinpqc_shared>\""
            "BITCOINPQC_STATIC_LIB=\"$<TARGET_FILE:bitcoinpqc>\""
            "BITCOINPQC_NM=\"${BITCOINPQC_NM}\""
            BITCOINPQC_NM_FORMAT=${BITCOINPQC_NM_FORMAT_VALUE}
            "BITCOINPQC_NM_DSO_ARGS=\"${BITCOINPQC_NM_DSO_ARGS_VALUE}\""
            "BITCOINPQC_NM_ARCHIVE_ARGS=\"${BITCOINPQC_NM_ARCHIVE_ARGS_VALUE}\""
        )
        add_test(NAME symbol_exports COMMAND symbol_export_test)

        # Driver-level: nm/pclose non-zero must fail even when nm prints the
        # 16-name allowlist. Dummy library paths; bitcoinpqc_nm_fail is nm.
        set(_nm_fail_dummy_so
            "${CMAKE_CURRENT_BINARY_DIR}/nm_fail_dummy.so")
        set(_nm_fail_dummy_a
            "${CMAKE_CURRENT_BINARY_DIR}/nm_fail_dummy.a")
        file(WRITE ${_nm_fail_dummy_so} "")
        file(WRITE ${_nm_fail_dummy_a} "")
        add_executable(bitcoinpqc_nm_fail
            tests/symbol_export_nm_fail.c
            tests/symbol_export_nm.c)
        target_include_directories(bitcoinpqc_nm_fail PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/tests)
        target_compile_definitions(bitcoinpqc_nm_fail PRIVATE
            BITCOINPQC_NM_FORMAT=${BITCOINPQC_NM_FORMAT_VALUE})
        add_executable(symbol_export_test_nm_fail
            tests/symbol_export_test.c
            tests/symbol_export_nm.c)
        target_include_directories(symbol_export_test_nm_fail PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/tests)
        target_compile_definitions(symbol_export_test_nm_fail PRIVATE
            "BITCOINPQC_SHARED_LIB=\"${_nm_fail_dummy_so}\""
            "BITCOINPQC_STATIC_LIB=\"${_nm_fail_dummy_a}\""
            "BITCOINPQC_NM=\"$<TARGET_FILE:bitcoinpqc_nm_fail>\""
            BITCOINPQC_NM_FORMAT=${BITCOINPQC_NM_FORMAT_VALUE}
            "BITCOINPQC_NM_DSO_ARGS=\"${BITCOINPQC_NM_DSO_ARGS_VALUE}\""
            "BITCOINPQC_NM_ARCHIVE_ARGS=\"${BITCOINPQC_NM_ARCHIVE_ARGS_VALUE}\""
        )
        add_dependencies(symbol_export_test_nm_fail bitcoinpqc_nm_fail)
        add_executable(symbol_exports_nm_nonzero_test
            tests/symbol_exports_nm_nonzero_test.c)
        target_compile_definitions(symbol_exports_nm_nonzero_test PRIVATE
            "BITCOINPQC_NM_FAIL_DRIVER=\"$<TARGET_FILE:symbol_export_test_nm_fail>\"")
        add_dependencies(symbol_exports_nm_nonzero_test
            symbol_export_test_nm_fail)
        add_test(NAME symbol_exports_nm_nonzero
            COMMAND symbol_exports_nm_nonzero_test)
    endif()

    if(UNIX AND NOT APPLE)
        set(_bitcoinpqc_sanitizer_flags
            "${CMAKE_C_FLAGS} ${CMAKE_EXE_LINKER_FLAGS} ${CMAKE_SHARED_LINKER_FLAGS}")
        if(_bitcoinpqc_sanitizer_flags MATCHES "fsanitize")
            message(STATUS "Skipping crypto_sign_interposition under sanitizers (LD_PRELOAD vs ASan runtime order)")
        else()
            add_library(crypto_sign_interposition_decoy SHARED
                tests/crypto_sign_interposition_decoy.c)
            set_target_properties(crypto_sign_interposition_decoy PROPERTIES
                C_VISIBILITY_PRESET default
                PREFIX ""
            )
            target_compile_options(crypto_sign_interposition_decoy PRIVATE
                -fvisibility=default)

            add_executable(crypto_sign_interposition_test
                tests/crypto_sign_interposition_test.c)
            target_link_libraries(crypto_sign_interposition_test PRIVATE bitcoinpqc_shared)
            target_include_directories(crypto_sign_interposition_test PRIVATE
                ${CMAKE_CURRENT_SOURCE_DIR}/include
                ${CMAKE_CURRENT_SOURCE_DIR}/tests
            )
            set_target_properties(crypto_sign_interposition_test PROPERTIES
                BUILD_RPATH "$<TARGET_FILE_DIR:bitcoinpqc_shared>"
            )
            add_test(NAME crypto_sign_interposition
                COMMAND ${CMAKE_COMMAND} -E env
                    "LD_PRELOAD=$<TARGET_FILE:crypto_sign_interposition_decoy>"
                    $<TARGET_FILE:crypto_sign_interposition_test>)
        endif()
    endif()
endif()

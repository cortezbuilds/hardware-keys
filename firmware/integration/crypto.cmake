# SPDX-License-Identifier: MPL-2.0
# Do not run CanoKey Crypto's glob or Ed25519 patch.
cmake_minimum_required(VERSION 3.16)
project(crypto C)
set(CMAKE_C_STANDARD 11)
set(USE_STATIC_TF_PSA_CRYPTO_LIBRARY ON CACHE BOOL "")
set(USE_SHARED_TF_PSA_CRYPTO_LIBRARY OFF CACHE BOOL "")
set(ENABLE_PROGRAMS OFF CACHE BOOL "")
set(ENABLE_TESTING OFF CACHE BOOL "")
add_subdirectory(tf-psa-crypto)
add_library(canokey-crypto STATIC
    src/aes.c src/algo.c src/block-cipher.c src/crc.c src/crypto-util.c
    src/ecc.c src/hmac.c src/memzero.c src/sha.c)
target_compile_definitions(canokey-crypto PUBLIC USE_MBEDCRYPTO)
target_link_libraries(canokey-crypto PUBLIC tfpsacrypto)
target_include_directories(canokey-crypto PUBLIC include tf-psa-crypto/include
                          tf-psa-crypto/drivers/builtin/include)

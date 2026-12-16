// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include <openssl/crypto.h>

#define mbedtls_platform_zeroize OPENSSL_cleanse

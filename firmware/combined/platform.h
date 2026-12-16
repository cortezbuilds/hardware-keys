// SPDX-License-Identifier: MPL-2.0
// Declare mandatory platform services for measurement. No dummy implementations.
#define MBEDTLS_PLATFORM_MS_TIME_ALT
#undef MBEDTLS_PSA_BUILTIN_GET_ENTROPY
#define MBEDTLS_PSA_DRIVER_GET_ENTROPY

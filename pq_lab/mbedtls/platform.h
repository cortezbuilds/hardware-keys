// SPDX-License-Identifier: GPL-3.0-only
// Only the two allocation hooks needed by the pinned portable wrappers.
#pragma once
#include <stddef.h>

void *mbedtls_calloc(size_t count, size_t width);
void mbedtls_free(void *ptr);

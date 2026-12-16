#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
ulimit -c 0
core=${1:?Core checkout}
psa=${2:?TF-PSA-Crypto checkout}
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
extra=()
if [[ ${SANITIZE:-0} == 1 ]]; then
    extra=('-fsanitize=address,undefined' -fno-sanitize-recover=all -fno-omit-frame-pointer)
fi
"${CC:-cc}" -std=gnu11 -O1 -Wall -Wextra -Werror "${extra[@]}" \
    -I"$here" -isystem "$core/include" -isystem "$core/littlefs" -isystem "$core/canokey-crypto/include" \
    -isystem "$psa/include" -isystem "$psa/drivers/builtin/include" \
    -DENABLE_NFC=0 '-DTF_PSA_CRYPTO_USER_CONFIG_FILE="psa_config.h"' \
    "$here/platform.c" "$here/tests.c" -o "$tmp/test"
timeout 20 "$tmp/test"

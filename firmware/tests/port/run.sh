#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Run offline against a local checkout of CanoKey Core with littlefs and Crypto headers.
set -euo pipefail
checkout=$(realpath "${1:?Usage: bash firmware/tests/port/run.sh PATH_TO_CORE}")
here=$(dirname "$0")
out=$(mktemp -d)
trap 'rm -rf -- "$out"' EXIT
(
    cd "$here/../.."
    python3 -B -c 'from pathlib import Path
import sys, build
build.stage(Path(sys.argv[1]).resolve(strict=True), Path(sys.argv[2]))' "$checkout" "$out/staged"
)
core="$out/staged/core"
for hz in 100 1000; do
    cc -std=c11 -O2 -Wall -Wextra -Werror -DENABLE_NFC=0 -DconfigTICK_RATE_HZ="$hz" \
        -I"$here/include" -I"$core/include" -I"$core/littlefs" \
        "$here/test_port.c" "$here/../../esp32s3/main/port.c" -o "$out/test_port"
    timeout 5 "$out/test_port"
    echo "Port host simulation passed at $hz Hz"
done

# Use Core’s -Wall for upstream code. Its unused apdu_output has a signedness warning under -Wextra.
cc -std=c11 -O2 -Wall -Werror -ffunction-sections -fdata-sections -Wl,--gc-sections \
    -I"$core/include" -I"$core/littlefs" -I"$core/canokey-crypto/include" \
    -I"$core/interfaces/USB/class/ctaphid" \
    "$here/test_parser.c" "$core/src/common.c" "$core/src/apdu.c" -o "$out/test_parser"
timeout 5 "$out/test_parser"
echo "Host command parsing passed"

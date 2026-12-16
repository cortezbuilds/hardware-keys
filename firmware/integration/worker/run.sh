#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
out=$(mktemp -d)
trap 'rm -rf -- "$out"' EXIT
here=$(dirname "$0")
flags=(-std=c11 -O2 -Wall -Wextra -Werror -pthread)
if [[ ${1:-} == --sanitize ]]; then
    flags+=("-fsanitize=address,undefined" -fno-sanitize-recover=all -fno-omit-frame-pointer)
fi
for hz in 100 1000; do
    "${CC:-cc}" "${flags[@]}" -DconfigTICK_RATE_HZ="$hz" "$here/test_worker.c" -o "$out/test"
    for scenario in normal startup creation preflight heap stack; do
        timeout 10 "$out/test" "$scenario"
    done
    echo "Worker simulation passed at $hz Hz"
done

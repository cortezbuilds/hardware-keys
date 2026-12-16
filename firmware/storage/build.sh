#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
export LC_ALL=C SOURCE_DATE_EPOCH=1787518681 IDF_COMPONENT_MANAGER=0
test "$PWD" = /work
git config --global --add safe.directory /opt/esp/idf
test "$(git -C "$IDF_PATH" rev-parse HEAD)" = 8c750b088c7cd857d079c0eeb495da199b359461
python3 -m pip --isolated install --disable-pip-version-check --no-index --no-deps \
    --require-hashes --target /tmp/generator --find-links=/work/wheels -r requirements.txt
export PYTHONPATH=/tmp/generator
python3 -IB scripts/gen_ctap_get_info.py --headers applets/ctap/{ctap-internal.h,cose-key.h} firmware-version.h \
    --restrict-algorithms 1 --credential-id-size 70 --output ctap_get_info_cbor.inc

compile_core() {
    local dir=$1 provider=$2 f
    shift 2
    inc=(-I. -Iworker -Iinclude -Icanokey-crypto/include -Ilittlefs -Itinycbor/src
         -Iinterfaces/USB/class/{ccid,ctaphid,kbdhid} -Icanokey-crypto/tf-psa-crypto/include
         -I"$provider"/tf-psa-crypto/include -Icanokey-crypto/tf-psa-crypto/drivers/builtin/include)
    flags=(-Wall -Werror -ffunction-sections -fdata-sections -fstack-usage -std=gnu11
           -DENABLE_IFACE_CCID=0 -DENABLE_IFACE_CTAPHID=0 -DENABLE_NFC=0 -DENABLE_APPLET_NDEF=0
           -DENABLE_IFACE_WEBUSB=0 -DENABLE_IFACE_KBDHID=0 -DENABLE_PASS=0
           -DUSE_MBEDCRYPTO -DCTAP_RESTRICT_ALGORITHMS=1 -DCBOR_STATIC_DEFINE -DCBOR_NO_FLOATING_POINT
           -DCBOR_PARSER_MAX_RECURSIONS=4 -DLFS_NO_MALLOC -DLFS_NO_DEBUG -DLFS_NO_WARN -DLFS_NO_ERROR
           '-DTF_PSA_CRYPTO_CONFIG_FILE="/work/minimal.h"' '-DTF_PSA_CRYPTO_USER_CONFIG_FILE="/work/platform/psa_config.h"')
    local files=(src/*.c applets/*/*.c littlefs/*.c tinycbor/src/*.c dispatch.c)
    mkdir -p "$dir"
    for f in "${files[@]}"; do
        if [[ "$f" == applets/piv/piv-attestation.c ]]; then continue; fi
        local cmd=("$CC" "${flags[@]}" "${inc[@]}" "$@" -c "$f" -o "$dir/${f//\//_}.o")
        "${cmd[@]}"
    done
}
# Use the same software provider, options and entry points on Linux.
cmake -G Ninja -S canokey-crypto -B hostcrypto -DGEN_FILES=ON -DCMAKE_C_COMPILER=gcc \
    -DCMAKE_C_FLAGS="-Werror -O2 -ffunction-sections -fdata-sections" \
    -DTF_PSA_CRYPTO_CONFIG_FILE=/work/minimal.h \
    -DTF_PSA_CRYPTO_USER_CONFIG_FILE=/work/platform/psa_config.h
ninja -C hostcrypto -j 4 canokey-crypto
CC=gcc
libs=("-Wl,--gc-sections" "-Wl,--start-group" hostcrypto/libcanokey-crypto.a
      hostcrypto/tf-psa-crypto/core/libtfpsacrypto.a "-Wl,--end-group")
ulimit -c 0
usb=components/tinyusb/src
run_lab() {
    local dir=$1
    shift
    compile_core "$dir" hostcrypto "$@"
    cc "${inc[@]}" "${flags[@]}" "$@" -std=c11 -c platform/platform.c -o "$dir/platform.o"
    cc "${inc[@]}" "${flags[@]}" "$@" -Iplatform -I"$usb" -pthread -DconfigTICK_RATE_HZ=1000 \
        bank.c test_bank.c grant.c test_grant.c store.c otp.c peers.c ctap_lab.c matrix.c \
        link.c usb.c mux.c presence.c "$usb"/{tusb,common/tusb_fifo,device/usbd,class/hid/hid_device}.c \
        "$dir"/*.o "${libs[@]}" -o "$dir/lab"
    timeout 240 "$dir/lab"
    echo "Storage suite passed ($dir)"
}

run_lab optimized -O2
run_lab sanitized -O1 '-fsanitize=address,undefined' -fno-omit-frame-pointer -fno-sanitize-recover=all -no-pie

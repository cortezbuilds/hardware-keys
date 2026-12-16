#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
export LC_ALL=C SOURCE_DATE_EPOCH=1787518681 IDF_COMPONENT_MANAGER=0
test "$PWD" = /work
git config --global --add safe.directory /opt/esp/idf
test "$(git -C "$IDF_PATH" rev-parse HEAD)" = 8c750b088c7cd857d079c0eeb495da199b359461
CC=xtensa-esp32s3-elf-gcc
test "$("$CC" -dumpfullversion)" = 14.2.0
python3 -m pip --isolated install --disable-pip-version-check --no-index --no-deps \
    --require-hashes --target /tmp/generator --find-links=/work/wheels -r requirements.txt
export PYTHONPATH=/tmp/generator
common=(-Werror -Os -ffunction-sections -fdata-sections -fstack-usage -fcallgraph-info=su -mlongcalls)
cmake -G Ninja -S canokey-crypto -B crypto -DCMAKE_SYSTEM_NAME=Generic \
    -DCMAKE_C_COMPILER="$CC" -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY \
    -DCMAKE_C_FLAGS="${common[*]}" -DGEN_FILES=ON -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
    -DTF_PSA_CRYPTO_CONFIG_FILE=/work/minimal.h \
    -DTF_PSA_CRYPTO_USER_CONFIG_FILE=/work/platform/psa_config.h
ninja -C crypto -j 4 canokey-crypto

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
    : > "$dir/plan"
    for f in "${files[@]}"; do
        if [[ "$f" == applets/piv/piv-attestation.c ]]; then continue; fi
        local cmd=("$CC" "${flags[@]}" "${inc[@]}" "$@" -c "$f" -o "$dir/${f//\//_}.o")
        printf '%q ' "${cmd[@]}" >> "$dir/plan"
        printf '\n' >> "$dir/plan"
        "${cmd[@]}"
    done
}
compile_core objects crypto -Os -mlongcalls -fcallgraph-info=su
xtensa-esp32s3-elf-ar rcs core.a objects/*.o

(
    unset PYTHONPATH
    cd idf
    idf.py -D IDF_TARGET=esp32s3 -D PROJECT_VER=composite-2 reconfigure
    ninja -C build -j 4
    elf=build/ck_platform.elf
    xtensa-esp32s3-elf-size "$elf" > build/size
    xtensa-esp32s3-elf-size -A "$elf" > build/sections
    xtensa-esp32s3-elf-nm -S "$elf" > build/symbols
    xtensa-esp32s3-elf-readelf -lW "$elf" > build/segments
    cat build/size
)

# Use the same software provider, options and entry points on Linux.
cmake -G Ninja -S canokey-crypto -B hostcrypto -DGEN_FILES=ON -DCMAKE_C_COMPILER=gcc \
    -DCMAKE_C_FLAGS="-Werror -O2 -ffunction-sections -fdata-sections" \
    -DTF_PSA_CRYPTO_CONFIG_FILE=/work/minimal.h \
    -DTF_PSA_CRYPTO_USER_CONFIG_FILE=/work/platform/psa_config.h
ninja -C hostcrypto -j 4 canokey-crypto
CC=gcc
compile_core host hostcrypto -O2
libs=("-Wl,--gc-sections" "-Wl,--start-group" hostcrypto/libcanokey-crypto.a
      hostcrypto/tf-psa-crypto/core/libtfpsacrypto.a "-Wl,--end-group")
ulimit -c 0
cc "${inc[@]}" "${flags[@]}" -O2 test_presence.c presence.c -o presence_check
timeout 10 ./presence_check
cc "${inc[@]}" "${flags[@]}" -O2 test_mux.c mux.c -o mux_check
timeout 10 ./mux_check
cc "${inc[@]}" "${flags[@]}" -O2 -std=c11 -c platform/platform.c -o platform.o
usb=components/tinyusb/src
cc "${inc[@]}" "${flags[@]}" -O2 -Iplatform -I"$usb" -pthread -DconfigTICK_RATE_HZ=1000 \
    native.c test_identity.c test_transport.c usb.c mux.c presence.c platform.o \
    "$usb"/{tusb,common/tusb_fifo,device/usbd,class/hid/hid_device}.c \
    host/*.o "${libs[@]}" -o native
timeout 70 python3 -B exercise.py
echo 'Full-speed TinyUSB, real applets, presence, revocation and reconnection passed.'
# Repeat with native Core, controller and transport instrumented.
# The same uninstrumented PSA provider is used for both host passes.
san=(-O1 '-fsanitize=address,undefined' -fno-omit-frame-pointer -fno-sanitize-recover=all -no-pie)
compile_core instrumented hostcrypto "${san[@]}"
cc "${inc[@]}" "${flags[@]}" "${san[@]}" -std=c11 -c platform/platform.c -o instrumented/platform.o
cc "${inc[@]}" "${flags[@]}" "${san[@]}" -Iplatform -I"$usb" -pthread -DconfigTICK_RATE_HZ=1000 \
    native.c test_identity.c test_transport.c usb.c mux.c presence.c \
    "$usb"/{tusb,common/tusb_fifo,device/usbd,class/hid/hid_device}.c \
    instrumented/*.o "${libs[@]}" -o native
timeout 70 python3 -B exercise.py
echo 'Sanitized native transport passed.'

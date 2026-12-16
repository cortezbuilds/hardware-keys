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
common=(-Os -ffunction-sections -fdata-sections -fstack-usage -fcallgraph-info=su -mlongcalls)
cmake -G Ninja -S canokey-crypto -B crypto -DCMAKE_SYSTEM_NAME=Generic \
    -DCMAKE_C_COMPILER="$CC" -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY \
    -DCMAKE_C_FLAGS="${common[*]}" -DGEN_FILES=ON -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
    -DTF_PSA_CRYPTO_CONFIG_FILE=/work/minimal.h \
    -DTF_PSA_CRYPTO_USER_CONFIG_FILE=/work/platform/psa_config.h
ninja -C crypto -j 4 canokey-crypto

python3 -IB scripts/gen_ctap_get_info.py --headers applets/ctap/{ctap-internal.h,cose-key.h} firmware-version.h \
    --restrict-algorithms 1 --credential-id-size 70 --output ctap_get_info_cbor.inc

compile_core() {
    local dir=$1 provider=$2 io=$3 f
    shift 3
    inc=(-I. -Iworker -Iinclude -Icanokey-crypto/include -Ilittlefs -Itinycbor/src
         -Iinterfaces/USB/class/{ccid,ctaphid,kbdhid} -Icanokey-crypto/tf-psa-crypto/include
         -I"$provider"/tf-psa-crypto/include -Icanokey-crypto/tf-psa-crypto/drivers/builtin/include)
    flags=(-Os -ffunction-sections -fdata-sections -fstack-usage -std=gnu11
           -DENABLE_IFACE_CCID="$io" -DENABLE_IFACE_CTAPHID="$io" -DENABLE_NFC=0 -DENABLE_APPLET_NDEF=0
           -DENABLE_IFACE_WEBUSB=0 -DENABLE_IFACE_KBDHID=0 -DENABLE_PASS=0
           -DUSE_MBEDCRYPTO -DCTAP_RESTRICT_ALGORITHMS=1 -DCBOR_STATIC_DEFINE -DCBOR_NO_FLOATING_POINT
           -DCBOR_PARSER_MAX_RECURSIONS=4 -DLFS_NO_MALLOC -DLFS_NO_DEBUG -DLFS_NO_WARN -DLFS_NO_ERROR
           '-DTF_PSA_CRYPTO_CONFIG_FILE="/work/minimal.h"' '-DTF_PSA_CRYPTO_USER_CONFIG_FILE="/work/platform/psa_config.h"')
    local files=(src/*.c applets/*/*.c littlefs/*.c tinycbor/src/*.c dispatch.c)
    if [[ "$io" == 1 ]]; then
        inc+=(-Ishim)
        files+=(interfaces/USB/class/*/*.c)
    fi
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
compile_core objects crypto 0 -mlongcalls -fcallgraph-info=su
xtensa-esp32s3-elf-ar rcs core.a objects/*.o

# Side comparison only. Same class engines and roots as Phase C, no IDF.
compile_core comparison crypto 1 -mlongcalls
roots=(device_init device_loop applets_install applets_poweroff fs_mount fs_format
       CCID_Init CCID_OutEvent CCID_InFinished CCID_AuxInFinished CCID_AbortPendingCommand
       CTAPHID_Init CTAPHID_OutEvent CTAPHID_TxContinue CTAPHID_TxReset set_touch_result)
xtensa-esp32s3-elf-ld -r --gc-sections "${roots[@]/#/-u}" comparison/*.o \
    --start-group crypto/libcanokey-crypto.a crypto/tf-psa-crypto/core/libtfpsacrypto.a \
    --end-group -Map=partial.map -o partial.o
xtensa-esp32s3-elf-size partial.o > partial.size

(
    unset PYTHONPATH
    cd idf
    idf.py -D IDF_TARGET=esp32s3 -D PROJECT_VER=integration-1 reconfigure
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
    -DCMAKE_C_FLAGS="-O1 -ffunction-sections -fdata-sections" \
    -DTF_PSA_CRYPTO_CONFIG_FILE=/work/minimal.h \
    -DTF_PSA_CRYPTO_USER_CONFIG_FILE=/work/platform/psa_config.h
ninja -C hostcrypto -j 4 canokey-crypto
CC=gcc
compile_core host hostcrypto 1
libs=("-Wl,--gc-sections" "-Wl,--start-group" hostcrypto/libcanokey-crypto.a
      hostcrypto/tf-psa-crypto/core/libtfpsacrypto.a "-Wl,--end-group")
ulimit -c 0
gcc "${inc[@]}" "${flags[@]}" -Wall -Werror -isystem include -DPLATFORM_CRYPTO_TESTS=1 \
    platform/platform.c platform/tests.c "${libs[@]}" -o failures
timeout 15 ./failures
gcc "${inc[@]}" "${flags[@]}" -Wall -Werror -isystem include -pthread -DconfigTICK_RATE_HZ=1000 \
    native.c test_policy.c test_dispatch.c platform/platform.c host/*.o "${libs[@]}" -o native
timeout 65 python3 -B exercise.py

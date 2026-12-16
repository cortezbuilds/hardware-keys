#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Build uninstalled, relocatable ESP32-S3 objects only inside the pinned container.
set -euo pipefail
export LC_ALL=C SOURCE_DATE_EPOCH=1787518681
test "$PWD" = /work
test "$(git -c safe.directory=/opt/esp/idf -C "$IDF_PATH" rev-parse HEAD)" = 8c750b088c7cd857d079c0eeb495da199b359461
prefix=xtensa-esp32s3-elf-
test "$("${prefix}gcc" -dumpfullversion)" = 14.2.0
for wheel in wheels/*.whl; do
    python3 -IB -m zipfile -e "$wheel" /tmp/generator
done
export PYTHONPATH=/tmp/generator
cmake -G Ninja -S canokey-crypto -B crypto -DCMAKE_SYSTEM_NAME=Generic \
    -DCMAKE_C_COMPILER=xtensa-esp32s3-elf-gcc -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY \
    -DCMAKE_C_FLAGS="-Os -ffunction-sections -fdata-sections -fstack-usage -mlongcalls" \
    -DGEN_FILES=ON -DTF_PSA_CRYPTO_USER_CONFIG_FILE=/work/platform.h -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
ninja -C crypto -j 5 canokey-crypto

# Drop the upstream weak PRNG. These partial links never run.
"${prefix}ar" d crypto/libcanokey-crypto.a rand.c.obj
partial() {
    local name=$1
    shift
    "${prefix}ld" -r --gc-sections "${@/#/-u}" --start-group \
        crypto/libcanokey-crypto.a crypto/tf-psa-crypto/core/libtfpsacrypto.a \
        --end-group -o "$name.o"
    "${prefix}size" "$name.o" > "$name.size"
    "${prefix}nm" -S "$name.o" > "$name.nm"
    "${prefix}readelf" -Wr "$name.o" > "$name.reloc"
}
ec=(K__short_weierstrass_{generate,sign,ecdh})
partial ecc "${ec[@]}"
paired() {
    local name=$1
    shift
    partial "$name" "$@"
    partial "ec_$name" "${ec[@]}" "$@"
}
for n in 512 768; do
    paired "kem$n" "ml_kem_${n}_"{keygen,encaps,decaps}
done
for n in 44 65; do
    paired "dsa$n" "ml_dsa_${n}_"{keygen,sign}
done
paired stream ml_dsa_65_{keygen,sign_seed_streaming,sign_streaming_abort}
paired piv_dsa ml_dsa_65_{keygen,sign_seed_mu_streaming,sign_streaming_abort}
paired piv_kem ml_kem_768_{seed_to_public,decaps_seed}

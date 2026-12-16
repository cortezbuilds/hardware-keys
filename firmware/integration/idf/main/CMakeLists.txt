# SPDX-License-Identifier: MPL-2.0
idf_component_register(
    SRCS "main.c" "/work/worker/worker.c" "/work/platform/platform.c" "/work/platform/esp.c"
    PRIV_REQUIRES bootloader_support esp_timer esp_hw_support freertos hal soc heap
)
target_include_directories(${COMPONENT_LIB} BEFORE PRIVATE
    /work/platform /work/worker /work/include /work/littlefs /work/interfaces/USB/class/ctaphid
    /work/canokey-crypto/include /work/canokey-crypto/tf-psa-crypto/include
    /work/canokey-crypto/tf-psa-crypto/drivers/builtin/include /work/crypto/tf-psa-crypto/include)
target_compile_definitions(${COMPONENT_LIB} PRIVATE
    TF_PSA_CRYPTO_CONFIG_FILE="/work/minimal.h"
    TF_PSA_CRYPTO_USER_CONFIG_FILE="/work/platform/psa_config.h"
    USE_MBEDCRYPTO LFS_NO_MALLOC)
target_compile_options(${COMPONENT_LIB} PRIVATE -fstack-usage -fcallgraph-info=su)
target_link_libraries(${COMPONENT_LIB} INTERFACE /work/core.a /work/crypto/libcanokey-crypto.a)
# IDF places its own PSA archive before component link libraries. Introduce
# the selected provider first. Section GC still discards unreachable code.
target_link_options(${COMPONENT_LIB} INTERFACE
    "-Wl,--whole-archive,/work/crypto/tf-psa-crypto/core/libtfpsacrypto.a,--no-whole-archive")
# Retain the uncalled entry points for resource accounting only. Never
# initialize an applet or mount, format or populate a store in this probe.
foreach(root applets_install applets_poweroff fs_mount device_init init_apdu_buffer
             platform_poll_timeout platform_now_ms device_set_timeout device_spinlock_lock
             device_spinlock_unlock device_atomic_compare_and_swap device_delay mbedtls_ms_time
             random32 psa_generate_key psa_destroy_key mbedtls_psa_external_get_random worker_submit worker_cancel
             worker_collect worker_budget)
    target_link_libraries(${COMPONENT_LIB} INTERFACE "-Wl,-u,${root}")
endforeach()

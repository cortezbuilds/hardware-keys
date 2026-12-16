# SPDX-License-Identifier: MPL-2.0
set(usb /work/components/tinyusb/src)
idf_component_register(
    SRCS "main.c" "/work/volume.c" "/work/resident.c" "/work/worker/worker.c" "/work/platform/platform.c" "/work/platform/esp.c"
         "/work/mux.c" "/work/presence.c" "/work/usb.c"
         "${usb}/tusb.c" "${usb}/common/tusb_fifo.c" "${usb}/device/usbd.c"
         "${usb}/class/hid/hid_device.c" "${usb}/portable/synopsys/dwc2/dcd_dwc2.c"
         "${usb}/portable/synopsys/dwc2/dwc2_common.c"
    PRIV_REQUIRES usb esp_partition esp_app_format esp_driver_gpio esp_driver_uart bootloader_support esp_timer esp_hw_support freertos hal soc heap
)
target_include_directories(${COMPONENT_LIB} BEFORE PRIVATE
    /work /work/interfaces/USB/class/ccid /work/interfaces/USB/class/kbdhid /work/tinycbor/src ${usb} /work/platform /work/worker /work/include /work/littlefs /work/interfaces/USB/class/ctaphid
    /work/canokey-crypto/include /work/canokey-crypto/tf-psa-crypto/include
    /work/canokey-crypto/tf-psa-crypto/drivers/builtin/include /work/crypto/tf-psa-crypto/include)
target_compile_definitions(${COMPONENT_LIB} PRIVATE
    TF_PSA_CRYPTO_CONFIG_FILE="/work/minimal.h"
    TF_PSA_CRYPTO_USER_CONFIG_FILE="/work/platform/psa_config.h"
    ENABLE_IFACE_CCID=0 ENABLE_IFACE_CTAPHID=0 ENABLE_IFACE_KBDHID=0 ENABLE_IFACE_WEBUSB=0
    ENABLE_NFC=0 ENABLE_PASS=0 ENABLE_APPLET_NDEF=0 CTAP_RESTRICT_ALGORITHMS=1
    CBOR_STATIC_DEFINE CBOR_NO_FLOATING_POINT CBOR_PARSER_MAX_RECURSIONS=4
    USE_MBEDCRYPTO LFS_NO_MALLOC)
target_compile_options(${COMPONENT_LIB} PRIVATE -fstack-usage -fcallgraph-info=su)
target_link_libraries(${COMPONENT_LIB} INTERFACE /work/core.a /work/crypto/libcanokey-crypto.a)
# IDF places its own PSA archive before component link libraries. Introduce
# the selected provider first. Section GC still discards unreachable code.
target_link_options(${COMPONENT_LIB} INTERFACE
    "-Wl,--whole-archive,/work/crypto/tf-psa-crypto/core/libtfpsacrypto.a,--no-whole-archive")
# Keep platform contracts visible for map and stack verification. Only
# volume_boot can initialize the four applets. Exclude generic installation.
foreach(root applets_poweroff fs_mount device_init init_apdu_buffer
             platform_poll_timeout platform_now_ms device_set_timeout device_spinlock_lock
             device_spinlock_unlock device_atomic_compare_and_swap device_delay mbedtls_ms_time
             random32 psa_generate_key psa_destroy_key mbedtls_psa_external_get_random worker_submit worker_cancel
             worker_collect worker_budget)
    target_link_libraries(${COMPONENT_LIB} INTERFACE "-Wl,-u,${root}")
endforeach()

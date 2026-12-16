# SPDX-License-Identifier: MPL-2.0
set(core "../core")
idf_component_register(
    SRCS "main.c" "port.c" "ccid.c" "usb.c" "lab.c" "storage.c" "backend.c"
         "${core}/src/common.c" "${core}/src/apdu.c" "${core}/src/fs.c"
         "${core}/applets/oath/oath.c" "${core}/littlefs/lfs.c" "${core}/littlefs/lfs_util.c"
    INCLUDE_DIRS "." "${core}/include" "${core}/littlefs" "${core}/canokey-crypto/include"
                 "${core}/interfaces/USB/class/ctaphid"
    PRIV_REQUIRES esp_timer freertos esp_partition esp_hw_support mbedtls tinyusb esp_tinyusb
)
target_compile_definitions(${COMPONENT_LIB} PRIVATE
    ENABLE_NFC=0 ENABLE_APPLET_NDEF=0 ENABLE_IFACE_CCID=0 ENABLE_IFACE_CTAPHID=0
    ENABLE_IFACE_KBDHID=0 ENABLE_IFACE_WEBUSB=0 ENABLE_PASS=0
    LFS_NO_MALLOC LFS_NO_DEBUG LFS_NO_WARN LFS_NO_ERROR
)

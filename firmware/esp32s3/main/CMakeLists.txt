# SPDX-License-Identifier: MPL-2.0
set(core "../core")
idf_component_register(
    SRCS "port.c" "probe.c" "${core}/src/common.c" "${core}/src/apdu.c"
    INCLUDE_DIRS "${core}/include" "${core}/littlefs" "${core}/canokey-crypto/include"
                 "${core}/interfaces/USB/class/ctaphid"
    PRIV_REQUIRES esp_timer freertos
)
target_compile_definitions(${COMPONENT_LIB} PRIVATE
    ENABLE_NFC=0 ENABLE_APPLET_NDEF=0 ENABLE_IFACE_CCID=0
    ENABLE_IFACE_CTAPHID=0 ENABLE_IFACE_KBDHID=0 ENABLE_IFACE_WEBUSB=0 ENABLE_PASS=0
)

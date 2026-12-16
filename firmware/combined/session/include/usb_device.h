// SPDX-License-Identifier: MPL-2.0
#pragma once
#include <ctaphid.h>

// Only a cookie for the host callbacks. No controller, endpoints or driver.
struct _USBD_HandleTypeDef { unsigned char cookie; };
extern USBD_HandleTypeDef usb_device;
enum { USBD_OK, USBD_BUSY };

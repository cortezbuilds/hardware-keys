// SPDX-License-Identifier: MPL-2.0
#pragma once
#include "usb_device.h"

enum { CTAPHID_IDLE, CTAPHID_BUSY };
void USBD_CTAPHID_ServiceReceive(void);
uint8_t USBD_CTAPHID_IsIdle(void);
uint8_t USBD_CTAPHID_WaitIdle(void);

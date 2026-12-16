// SPDX-License-Identifier: MPL-2.0
#pragma once
#include "usb_device.h"

enum { CCID_STATE_IDLE, CCID_STATE_RECEIVE_DATA, CCID_STATE_DISCARD_DATA };
enum { CCID_TX_RESPONSE, CCID_TX_TIME_EXTENSION, CCID_TX_AUXILIARY };
void USBD_CCID_ServiceReceive(void);
uint8_t CCID_Response_IsIdle(void);
uint8_t CCID_Response_SendData(USBD_HandleTypeDef *, const uint8_t *, uint16_t, uint8_t);

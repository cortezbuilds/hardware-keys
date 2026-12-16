// SPDX-License-Identifier: MPL-2.0
#pragma once
#include "grant.h"

enum health inspect(struct snapshot *s);
bool provision(struct snapshot *s);
bool reset_applet(enum app target);
void staging_writes(bool enable);
enum health validate_store(void);
void check_damage(struct snapshot *s);
void check_exhaustion(void);

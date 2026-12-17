/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — wire filters by name: those an application registers and those
 * plugins bring (include/uvpn_plugin.h)
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#ifndef UVPN_PLUGIN_INT_H
#define UVPN_PLUGIN_INT_H

#include "uvpn_plugin.h"

/* The filter registered as @name, or NULL */
const struct uvpn_wire_filter *wire_filter_find(const char *name);

#endif /* UVPN_PLUGIN_INT_H */

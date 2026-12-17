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

/*
 * Load the plugin at @path and register its filters.  The path must be
 * absolute; the file it resolves to, and every directory above it, owned
 * by root or by us and writable by nobody else.  0, or -1 (logged).
 */
int plugin_load(const char *path);

/* What loading @path would refuse before opening it: 0, or -1 (logged) */
int plugin_check(const char *path);

/* Let plugins load: for the daemon only, an application registers its
 * filters instead */
void plugin_allow_loading(void);

#ifndef _WIN32
#include <limits.h>

/* The path check: 0 with @resolved the file to load, or -1 (logged) */
int plugin_path_check(const char *path, char resolved[PATH_MAX]);
#endif

#endif /* UVPN_PLUGIN_INT_H */

// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — a plugin for the plugin unit test: filter "stub", which passes
 * every packet.  STUB_PLUGIN=null makes it refuse to start, =bad adds a
 * filter uvpn refuses after "stub".
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include <stdlib.h>
#include <string.h>

#include "uvpn_plugin.h"

/* cppcheck-suppress constParameterCallback ; the ops' signature */
static enum ldco_wire_verdict stub_pkt(struct ldco_wire_pkt *p, void *user)
{
	(void)p;
	(void)user;
	return LDCO_WIRE_PASS;
}

static const struct ldco_wire_ops stub_ops = {
	.size = sizeof(struct ldco_wire_ops),
	.tx = stub_pkt,
};

static void *stub_create(int argc, const char *const *argv)
{
	(void)argc;
	(void)argv;
	return (void *)&stub_ops;
}

static const struct uvpn_wire_filter stub_filters[] = {
	{ sizeof(struct uvpn_wire_filter), "stub", &stub_ops, stub_create,
	  NULL },
	{ sizeof(struct uvpn_wire_filter), "none", &stub_ops, stub_create,
	  NULL },
};

static const struct uvpn_plugin stub_plugin = {
	sizeof(struct uvpn_plugin), "stub", "1", stub_filters, 1,
};

static const struct uvpn_plugin stub_bad = {
	sizeof(struct uvpn_plugin), "stub", "1", stub_filters, 2,
};

const struct uvpn_plugin *uvpn_plugin_init_v1(const struct uvpn_plugin_host *h)
{
	const char *mode = getenv("STUB_PLUGIN");

	(void)h;
	if (mode && !strcmp(mode, "null"))
		return NULL;
	return mode && !strcmp(mode, "bad") ? &stub_bad : &stub_plugin;
}

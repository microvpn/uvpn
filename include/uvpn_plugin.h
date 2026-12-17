/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — the interface of a wire-filter plugin
 *
 * A wire filter rewrites the packets of uvpn's transport sockets as they go
 * on the wire (libdco.h, "Wire filters").  uvpn gets filters two ways, both
 * by name: a shared object a 'wire-plugin PATH' line loads, which exports
 * UVPN_PLUGIN_ENTRY, or a filter an application compiles in and registers
 * with uvpn_register_wire_filter() (uvpn.h).  A 'wire-filter NAME ARGS'
 * line then puts one on the sockets.
 *
 * A plugin links neither libdco nor uvpn: it takes libdco's types from
 * libdco.h and calls back through the host table it is handed.  It is
 * trusted code, run in uvpn's process next to its keys, and never
 * unloaded.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#ifndef UVPN_PLUGIN_H
#define UVPN_PLUGIN_H

#include <stddef.h>

#include "libdco.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The symbol a plugin exports: a uvpn_plugin_init_fn */
#define UVPN_PLUGIN_ENTRY "uvpn_plugin_init_v1"

/* What uvpn hands a plugin, valid for the life of the process */
struct uvpn_plugin_host {
	size_t size; /* sizeof(struct uvpn_plugin_host) */
	/* libdco's calls a filter makes: ldco_wire_send() and the like */
	const struct ldco_wire_host *wire;
	/* uvpn's log: one line, '\n' included */
	void (*log)(const char *fmt, ...);
};

/* One filter, by the name a 'wire-filter' line gives */
struct uvpn_wire_filter {
	size_t size; /* sizeof(struct uvpn_wire_filter) */
	const char *name;
	const struct ldco_wire_ops *ops;
	/*
	 * The state for one 'wire-filter' line, from its arguments: the
	 * attach_user of ldco_socket_set_wire() on every socket the line puts
	 * it on.  NULL refuses the arguments, after logging why.  @argv, the
	 * @argc arguments after the name, ends with a NULL; its strings stay
	 * valid until destroy.
	 */
	void *(*create)(int argc, const char *const *argv);
	/* Once its sockets are closed; may be NULL */
	void (*destroy)(void *state);
};

struct uvpn_plugin {
	size_t size; /* sizeof(struct uvpn_plugin) */
	const char *name, *version;
	const struct uvpn_wire_filter *filters;
	int nfilters;
};

/*
 * The entry point: the plugin's table, which must stay valid, or NULL.  It
 * may run again, on every run of the engine in the same process: it then
 * returns the same table.
 */
typedef const struct uvpn_plugin *(*uvpn_plugin_init_fn)(
	const struct uvpn_plugin_host *host);

const struct uvpn_plugin *uvpn_plugin_init_v1(const struct uvpn_plugin_host *host);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_PLUGIN_H */

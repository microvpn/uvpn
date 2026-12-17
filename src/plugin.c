// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — wire filters by name
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include "compat.h"
#include <string.h>

#include "log.h"
#include "plugin.h"
#include "uvpn.h"

#define MAX_WIRE_FILTERS 16

static const struct uvpn_wire_filter *filters[MAX_WIRE_FILTERS];
static int nfilters;

int uvpn_register_wire_filter(const struct uvpn_wire_filter *f)
{
	const char *name = f && f->name ? f->name : "(unnamed)";

	/* ops as libdco takes them: up to rx at least, no field it does not
	 * know, and something to do */
	if (!f || f->size < sizeof(*f) || !f->name || !*f->name ||
	    strpbrk(f->name, " \t") || !strcmp(f->name, "none") || !f->ops ||
	    f->ops->size < offsetof(struct ldco_wire_ops, tick) ||
	    f->ops->size > sizeof(struct ldco_wire_ops) ||
	    (!f->ops->tx && !f->ops->rx) ||
	    f->ops->max_overhead > LDCO_WIRE_MAX_OVERHEAD || !f->create) {
		logmsg("uvpn: wire filter %s: incomplete or invalid\n", name);
		return -1;
	}
	for (int i = 0; i < nfilters; i++) {
		/* a run after the first registers the same again */
		if (filters[i] == f)
			return 0;
		if (!strcmp(filters[i]->name, f->name)) {
			logmsg("uvpn: wire filter %s: registered twice\n",
			       name);
			return -1;
		}
	}
	if (nfilters == MAX_WIRE_FILTERS) {
		logmsg("uvpn: wire filter %s: too many filters (max %d)\n",
		       name, MAX_WIRE_FILTERS);
		return -1;
	}
	filters[nfilters++] = f;
	return 0;
}

const struct uvpn_wire_filter *wire_filter_find(const char *name)
{
	for (int i = 0; i < nfilters; i++)
		if (!strcmp(filters[i]->name, name))
			return filters[i];
	return NULL;
}

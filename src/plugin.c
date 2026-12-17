// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — wire filters by name
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#define _GNU_SOURCE

#include "compat.h"
#ifndef _WIN32
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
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

static bool loading_allowed;

void plugin_allow_loading(void)
{
	loading_allowed = true;
}

static int plugin_allowed(const char *path)
{
	if (loading_allowed)
		return 0;
	logmsg("uvpn: wire-plugin %s: not in an application, which registers its filters instead\n",
	       path);
	return -1;
}

#ifdef _WIN32
int plugin_check(const char *path)
{
	if (plugin_allowed(path) < 0)
		return -1;
	logmsg("uvpn: plugin %s: plugins are not supported on Windows yet\n",
	       path);
	return -1;
}

int plugin_load(const char *path)
{
	return plugin_check(path);
}
#else
/* Can only root and we replace or change @p? Logs if not. */
static bool path_entry_safe(const char *p, const struct stat *st)
{
	if (st->st_uid != 0 && st->st_uid != geteuid()) {
		logmsg("uvpn: plugin: %s is owned by uid %u, neither root nor us\n",
		       p, (unsigned int)st->st_uid);
		return false;
	}
	/* sticky or not: others could still create a name we then load */
	if (st->st_mode & (S_IWGRP | S_IWOTH)) {
		logmsg("uvpn: plugin: %s is writable by group or others\n", p);
		return false;
	}
	return true;
}

int plugin_path_check(const char *path, char resolved[PATH_MAX])
{
	struct stat st;
	char dir[PATH_MAX];

	if (path[0] != '/') {
		logmsg("uvpn: plugin %s: the path must be absolute\n", path);
		return -1;
	}
	if (!realpath(path, resolved)) {
		logmsg("uvpn: plugin %s: %s\n", path, strerror(errno));
		return -1;
	}
	if (lstat(resolved, &st) < 0 || !S_ISREG(st.st_mode)) {
		logmsg("uvpn: plugin %s: not a regular file\n", resolved);
		return -1;
	}
	if (!path_entry_safe(resolved, &st))
		return -1;
	/* every directory up to the root: one writable anywhere above lets
	 * the checked one be renamed away and another put in its place */
	snprintf(dir, sizeof(dir), "%s", resolved);
	for (;;) {
		char *slash = strrchr(dir, '/');

		if (slash == dir)
			slash[1] = '\0';
		else
			*slash = '\0';
		if (lstat(dir, &st) < 0 || !S_ISDIR(st.st_mode)) {
			logmsg("uvpn: plugin: %s: not a directory\n", dir);
			return -1;
		}
		if (!path_entry_safe(dir, &st))
			return -1;
		if (!strcmp(dir, "/"))
			return 0;
	}
}

/* Load the plugin at @real, checked, and register its filters: 0, or -1 */
static int plugin_open(const char *real)
{
	/* the plugin keeps it */
	static struct uvpn_plugin_host host;
	const struct uvpn_plugin *pl;
	int registered = nfilters;
	uvpn_plugin_init_fn init;
	void *h;

	host = (struct uvpn_plugin_host){
		.size = sizeof(host),
		.wire = ldco_wire_host(),
		.log = logmsg,
	};
	/* kept open once a filter registered: its callbacks may run until
	 * the end */
	h = dlopen(real, RTLD_NOW | RTLD_LOCAL);
	if (!h) {
		logmsg("uvpn: plugin %s: %s\n", real, dlerror());
		return -1;
	}
	init = (uvpn_plugin_init_fn)dlsym(h, UVPN_PLUGIN_ENTRY);
	if (!init) {
		logmsg("uvpn: plugin %s: no %s\n", real, UVPN_PLUGIN_ENTRY);
		goto err;
	}
	pl = init(&host);
	if (!pl || pl->size < sizeof(*pl) || !pl->name || !pl->version ||
	    pl->nfilters < 0 || (pl->nfilters && !pl->filters)) {
		logmsg("uvpn: plugin %s: refused to start, or an invalid table\n",
		       real);
		goto err;
	}
	logmsg("uvpn: plugin %s %s (%s)\n", pl->name, pl->version, real);
	/* the filters are laid out as the plugin was built */
	for (int i = 0; i < pl->nfilters; i++) {
		const struct uvpn_wire_filter *f =
			(const void *)((const char *)pl->filters +
				       (size_t)i * pl->filters->size);

		if (pl->filters->size < sizeof(*f) ||
		    uvpn_register_wire_filter(f) < 0) {
			/* none of a plugin refused */
			nfilters = registered;
			goto err;
		}
	}
	return 0;
err:
	dlclose(h);
	return -1;
}

int plugin_check(const char *path)
{
	char real[PATH_MAX];

	if (plugin_allowed(path) < 0)
		return -1;
	return plugin_path_check(path, real);
}

int plugin_load(const char *path)
{
	char real[PATH_MAX];

	if (plugin_allowed(path) < 0 || plugin_path_check(path, real) < 0)
		return -1;
	return plugin_open(real);
}
#endif

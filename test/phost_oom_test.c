/* SPDX-License-Identifier: MPL-2.0 */
/*
 * phost when memory runs out: a read's answer that cannot be allocated
 * stays a read under way, and the next tick answers it EIO.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail; /* realloc fails while set */

static void *t_realloc(void *p, size_t n)
{
	return g_fail ? NULL : realloc(p, n);
}

#define realloc t_realloc
#include "../phost/phost.c"
#undef realloc

static int g_checks, g_failed;

#define CHECK(cond)                                                            \
	do {                                                                   \
		g_checks++;                                                    \
		if (!(cond)) {                                                 \
			g_failed++;                                            \
			fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, \
				__LINE__, #cond);                              \
		}                                                              \
	} while (0)

static const struct ph_tunnel DOWN = { PH_DOWN, PH_NOBODY, 0 };
static const char RD[] = "op=disk-encryption\nid=7\n";

/* a read asked for at @now; its number, 0 if refused */
static uint32_t ask(struct ph_host *h, uint64_t now, int *busy)
{
	struct ph_reply r;
	ph_request(h, RD, strlen(RD), &DOWN, NULL, now, &r);
	uint32_t n = r.action == PH_READ_DISK ? r.read : 0;
	if (busy)
		*busy = r.text.p && strstr(r.text.p, "errno=EBUSY\n");
	ph_reply_free(&r);
	return n;
}

int main(void)
{
	struct ph_host h;
	struct ph_out o = { 0 }, ev = { 0 };
	const struct ph_volume v = { "C:", 1, 1, 1, NULL };
	int busy = 0;
	ph_init(&h);
	h.reads = PH_READS_DISK;

	/* the answer does not fit: nothing to send, the read holds */
	uint32_t n = ask(&h, 1000, NULL);
	CHECK(n);
	g_fail = 1;
	ph_read_done(&h, n, NULL, &v, 1, &o);
	CHECK(!o.len);
	g_fail = 0;
	ph_out_free(&o);
	CHECK(!ask(&h, 1001, &busy) && busy);
	ph_read_done(&h, n, NULL, &v, 1, &o);
	CHECK(!o.len);

	/* a tick whose own reply fails keeps it; the next one says EIO,
	 * long before PH_READ_MS */
	g_fail = 1;
	ph_tick(&h, 1002, &ev, &o);
	g_fail = 0;
	CHECK(!o.len);
	ph_out_free(&o);
	ph_tick(&h, 1003, &ev, &o);
	CHECK(o.p && !strcmp(o.p, "id=7\nstatus=error\nerrno=EIO\n"
				  "message=the read failed\n"));
	CHECK(!ev.len);
	ph_out_free(&o);
	ph_tick(&h, 1004, &ev, &o);
	CHECK(!o.len);

	/* then a new read is taken */
	n = ask(&h, 1005, NULL);
	CHECK(n);

	/* a restart before the tick: the EIO goes nowhere */
	g_fail = 1;
	ph_read_done(&h, n, NULL, &v, 1, &o);
	g_fail = 0;
	ph_out_free(&o);
	ph_restarted(&h);
	ph_tick(&h, 1006, &ev, &o);
	CHECK(!o.len);
	CHECK(ask(&h, 1007, NULL));

	printf("%d checks, %d failed\n", g_checks, g_failed);
	return g_failed != 0;
}

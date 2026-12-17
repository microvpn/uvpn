/* SPDX-License-Identifier: MPL-2.0 */
/*
 * phost under a fuzzer: any bytes as a provider's request, a press, a text.
 * Nothing may crash or read past what it was given (build with
 * -fsanitize=fuzzer,address), and what phost accepts must hold its rules.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "phost.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static struct ph_host h;
	static int ready;
	if (!ready || (size && data[0] == 0xff)) {
		ph_init(&h);
		ready = 1;
	}
	uint8_t mode = size ? data[0] : 0;
	const char *msg = (const char *)data + (size ? 1 : 0);
	size_t len = size ? size - 1 : 0;

	/* the request, against any tunnel; a press now and then */
	static const char *const presses[] = { "sign-in",	"connect",
					       "cancel",	"sign-out",
					       "remove-device", "disconnect",
					       "bogus",		"connect" };
	struct ph_tunnel t = { (enum ph_state)(mode % 3),
			       (enum ph_owner)((mode >> 2) % 3),
			       (mode >> 4) & 1 };
	struct ph_reply r;
	if (mode & 0x20) {
		ph_press(&h, presses[(mode >> 5) & 7], &t, 1000 + mode, &r);
		/* a stop holds; a press's event is a whole event */
		if (r.action == PH_STOP && !h.held)
			abort();
		if (r.event.p && strncmp(r.event.p, "ev=user\naction=", 15))
			abort();
		ph_reply_free(&r);
	}
	int held = h.held;
	ph_request(&h, msg, len, &t, mode & 0x40 ? "refused" : NULL,
		   1000 + mode, &r);
	/* a start: never held, never over someone else's tunnel, within the
	 * request */
	if (r.action == PH_START &&
	    (held || t.owner == PH_OTHER || r.profile < msg ||
	     r.profile + r.profile_len > msg + len))
		abort();
	ph_reply_free(&r);

	struct ph_out s = { 0 };
	ph_status(&h, 1000 + mode, &s);
	/* one line a value: a value never breaks the status's lines */
	if (s.p && (strchr(s.p, '\r') || strstr(s.p, "\n\n")))
		abort();
	ph_out_free(&s);

	/* the rules alone, on a NUL-ended copy */
	char *z = malloc(len + 1);
	if (!z)
		return 0;
	memcpy(z, msg, len);
	z[len] = '\0';
	char out[300];
	size_t n = ph_clean(z, len, out, sizeof(out));
	if (n >= sizeof(out) || out[n] != '\0')
		abort();
	for (size_t i = 0; i < n; i++)
		if ((unsigned char)out[i] < 0x20 ||
		    (unsigned char)out[i] == 0x7f)
			abort();
	free(z);
	return 0;
}

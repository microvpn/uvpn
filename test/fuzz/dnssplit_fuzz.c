/* SPDX-License-Identifier: MPL-2.0 */
/*
 * dnssplit under a fuzzer: any bytes as a DNS query.  Nothing may crash or
 * read past what it was given (build with -fsanitize=fuzzer,address), and a
 * name it accepts must be one the matching can trust.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "dnssplit.h"

static const struct dnssplit_rec recs[] = {
	{ .domains = { "corp.example", "lab." }, .ndomains = 2 },
	{ .domains = { "dev.corp.example" }, .ndomains = 1 },
	{ .ndomains = 0 },
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char name[DNSSPLIT_NAMELEN];
	int end = dnssplit_query_name(data, size, name);

	if (end < 0)
		return 0;
	size_t n = strlen(name);

	/* lowercase printable labels, no empty one, within the bounds */
	if ((size_t)end > size || n >= DNSSPLIT_NAMELEN ||
	    (n && (name[0] == '.' || name[n - 1] == '.')) ||
	    strstr(name, ".."))
		abort();
	for (size_t i = 0; i < n; i++)
		if (name[i] < 0x21 || name[i] > 0x7e ||
		    (name[i] >= 'A' && name[i] <= 'Z'))
			abort();
	int r = dnssplit_pick(recs, 3, name);

	if (r < 0 || r > 2)
		abort();
	if (r == 1 && !dnssplit_name_in(name, "dev.corp.example"))
		abort();
	return 0;
}

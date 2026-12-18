/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — helpers for the one-shot command-line tools.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#ifndef UVPN_CLI_H
#define UVPN_CLI_H

#include <stdio.h>
#include <string.h>
#include <openssl/ssl.h> /* secure wiping, on OpenSSL and wolfSSL alike */
#include <openssl/rand.h>

/* Fill @buf with @len random bytes for a new secret key: from OpenSSL's
 * private generator, which wolfSSL lacks.  Returns 1 on success. */
static inline int cli_secret_bytes(unsigned char *buf, int len)
{
#ifdef UVPN_WOLFSSL
	return RAND_bytes(buf, len);
#else
	return RAND_priv_bytes(buf, len);
#endif
}

/*
 * Read a secret value from the first line of stdin: the value alone, or
 * after @directive as in a config line ("privkey <value>"), so a tool's
 * output can be piped in.  Secrets never come from the command line.
 * Copies the value into @out (capacity @cap).  Returns 0, or -1 on a
 * missing, oversized or malformed line.
 */
static inline int cli_read_value(const char *directive, char *out,
				 size_t cap)
{
	char line[512];
	size_t dl = strlen(directive);
	char *p;
	const char *end;
	int ret = -1;

	if (!fgets(line, sizeof(line), stdin))
		goto out;
	p = line + strspn(line, " \t");
	if (!strncmp(p, directive, dl) && (p[dl] == ' ' || p[dl] == '\t'))
		p += dl + strspn(p + dl, " \t");
	end = p + strcspn(p, " \t\r\n");
	if (end == p || (size_t)(end - p) >= cap ||
	    end[strspn(end, " \t\r\n")] != '\0')
		goto out;
	memcpy(out, p, (size_t)(end - p));
	out[end - p] = '\0';
	ret = 0;
out:
	OPENSSL_cleanse(line, sizeof(line));
	return ret;
}

#endif /* UVPN_CLI_H */

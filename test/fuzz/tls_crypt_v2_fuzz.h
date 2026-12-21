/* SPDX-License-Identifier: MPL-2.0 */
/*
 * The tls-crypt-v2 fuzz target's seed, for its driver.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#ifndef UVPN_TLS_CRYPT_V2_FUZZ_H
#define UVPN_TLS_CRYPT_V2_FUZZ_H

#include <stddef.h>
#include <stdint.h>

/* A HARD_RESET_CLIENT_V3 that opens: a wrapped reset with @plen bytes of
 * payload and its WKc, under the target's server key, at @out (@cap
 * bytes).  Returns its length. */
size_t v2_fuzz_seed(uint8_t *out, size_t cap, size_t plen);

#endif

// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — the standalone daemon: the engine, run from the command line
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include "uvpn.h"

int main(int argc, char **argv)
{
	return uvpn_main(argc, argv);
}

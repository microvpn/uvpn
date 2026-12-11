// SPDX-License-Identifier: MPL-2.0
/*
 * restart-harness — run uvpn_main() several times in one process, as an
 * embedder restarting the engine does.  Usage:
 *
 *   uvpn-restart-harness SECS CONFIG [SECS CONFIG ...]
 *
 * Each run gets --config CONFIG and is stopped after SECS seconds (or
 * ends on its own first).
 */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int uvpn_main(int argc, char **argv);
void uvpn_request_stop(void);

static void *stop_after(void *arg)
{
	sleep((unsigned)*(int *)arg);
	uvpn_request_stop();
	return NULL;
}

int main(int argc, char **argv)
{
	for (int i = 1; i + 1 < argc; i += 2) {
		int secs = atoi(argv[i]);
		char *av[] = { "uvpn", "--config", argv[i + 1], NULL };
		pthread_t t;

		fprintf(stderr, "restart-harness: run %d (%s)\n", i / 2 + 1,
			argv[i + 1]);
		pthread_create(&t, NULL, stop_after, &secs);
		int rc = uvpn_main(3, av);
		/* the stop must not reach the next run */
		pthread_join(t, NULL);
		fprintf(stderr, "restart-harness: run %d returned %d\n",
			i / 2 + 1, rc);
	}
	return 0;
}

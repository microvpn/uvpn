// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — unit tests of the plugins: the path check (an absolute path,
 * resolved, to a regular file that it and every directory above it leave
 * to root and us), registering filters, loading the stub plugin and
 * running the sample's filters, the plugins' paths the arguments.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#include "src/plugin.c"

#include "unit.h"

/* the directory as the check names it: Darwin's /tmp is a link */
static char tmpdir[PATH_MAX], file[PATH_MAX + 16], link_path[PATH_MAX + 16];

/* A private directory under /tmp holding a 0644 file and a link to it */
static void setup(void)
{
	char tmp[] = "/tmp/uvpn-plugin-XXXXXX";
	FILE *f;

	if (!mkdtemp(tmp) || !realpath(tmp, tmpdir))
		exit(2);
	snprintf(file, sizeof(file), "%s/p.so", tmpdir);
	snprintf(link_path, sizeof(link_path), "%s/link.so", tmpdir);
	f = fopen(file, "w");
	if (!f || fclose(f) || chmod(file, 0644) || symlink(file, link_path))
		exit(2);
}

static void cleanup(void)
{
	unlink(link_path);
	unlink(file);
	rmdir(tmpdir);
}

static int check(const char *path)
{
	char resolved[PATH_MAX];

	unit_log_reset();
	return plugin_path_check(path, resolved);
}

static void test_relative(void)
{
	CHECK(check("p.so") < 0);
	CHECK_LOG("must be absolute");
	CHECK(check("./p.so") < 0);
}

static void test_missing(void)
{
	char p[PATH_MAX + 16];

	snprintf(p, sizeof(p), "%s/none.so", tmpdir);
	CHECK(check(p) < 0);
	CHECK_LOG("none.so");
}

static void test_not_regular(void)
{
	CHECK(check(tmpdir) < 0);
	CHECK_LOG("not a regular file");
}

static void test_file_writable(void)
{
	CHECK(chmod(file, 0664) == 0);
	CHECK(check(file) < 0);
	CHECK_LOG("p.so is writable by group or others");
	CHECK(chmod(file, 0646) == 0);
	CHECK(check(file) < 0);
	CHECK_LOG("p.so is writable by group or others");
	CHECK(chmod(file, 0644) == 0);
}

static void test_dir_writable(void)
{
	char want[PATH_MAX + 32];

	snprintf(want, sizeof(want), "%s is writable", tmpdir);
	CHECK(chmod(tmpdir, 0770) == 0);
	CHECK(check(file) < 0);
	CHECK_LOG(want);
	CHECK(chmod(tmpdir, 0700) == 0);
}

/* /tmp: writable by all, sticky or not */
static void test_ancestor_writable(void)
{
	CHECK(check(file) < 0);
	CHECK_LOG("/tmp is writable by group or others");
}

/* The checks run on where the link points */
static void test_symlink_resolved(void)
{
	CHECK(chmod(file, 0664) == 0);
	CHECK(check(link_path) < 0);
	CHECK_LOG("/p.so is writable by group or others");
	CHECK(chmod(file, 0644) == 0);
}

/* A link in the middle of the path: the directory it points to is checked */
static void test_symlink_middle(void)
{
	char real[PATH_MAX + 16], mid[PATH_MAX + 16], p[PATH_MAX + 32];
	char want[PATH_MAX + 48];

	snprintf(real, sizeof(real), "%s/real", tmpdir);
	snprintf(mid, sizeof(mid), "%s/mid", tmpdir);
	snprintf(p, sizeof(p), "%s/p.so", real);
	CHECK(mkdir(real, 0700) == 0 && chmod(real, 0770) == 0);
	CHECK(symlink(real, mid) == 0);
	CHECK(link(file, p) == 0);
	snprintf(p, sizeof(p), "%s/p.so", mid);
	snprintf(want, sizeof(want), "%s is writable", real);
	CHECK(check(p) < 0);
	CHECK_LOG(want);
	snprintf(p, sizeof(p), "%s/p.so", real);
	unlink(p);
	unlink(mid);
	rmdir(real);
}

/* Owned by neither root nor us: only real root can make such a file */
static void test_third_uid(void)
{
	if (geteuid() != 0 || chown(file, 12345, (gid_t)-1) < 0) {
		printf("SKIP: test_third_uid (not root)\n");
		return;
	}
	CHECK(check(file) < 0);
	CHECK_LOG("p.so is owned by uid 12345, neither root nor us");
	CHECK(chown(file, 0, (gid_t)-1) == 0);
}

/* Root's own: /bin/sh, usually through a link, under root's directories */
static void test_root_owned(void)
{
	char resolved[PATH_MAX];

	CHECK(plugin_path_check("/bin/sh", resolved) == 0);
	CHECK(resolved[0] == '/');
}

static void *create_stub(int argc, const char *const *argv)
{
	(void)argc;
	(void)argv;
	return &unit_failures;
}

static enum ldco_wire_verdict pass(struct ldco_wire_pkt *p, void *user)
{
	(void)p;
	(void)user;
	return LDCO_WIRE_PASS;
}

static void test_register(void)
{
	static const struct ldco_wire_ops ops = { .size = sizeof(ops),
						  .rx = pass };
	static const struct ldco_wire_ops fat = {
		.size = sizeof(fat),
		.max_overhead = LDCO_WIRE_MAX_OVERHEAD + 1,
		.rx = pass,
	};
	static const struct ldco_wire_ops idle = { .size = sizeof(idle) };
	static const struct ldco_wire_ops newer = { .size = sizeof(newer) + 8,
						    .rx = pass };
	static const struct uvpn_wire_filter t = { sizeof(t), "t", &ops,
						   create_stub, NULL };
	static const struct uvpn_wire_filter t2 = { sizeof(t2), "t", &ops,
						    create_stub, NULL };
	static const struct uvpn_wire_filter none = { sizeof(none), "none",
						      &ops, create_stub, NULL };
	static const struct uvpn_wire_filter nocreate = { sizeof(nocreate),
							  "n", &ops, NULL, NULL };
	static const struct uvpn_wire_filter big = { sizeof(big), "b", &fat,
						     create_stub, NULL };
	static const struct uvpn_wire_filter noop = { sizeof(noop), "i", &idle,
						      create_stub, NULL };
	static const struct uvpn_wire_filter later = { sizeof(later), "l",
						       &newer, create_stub,
						       NULL };

	CHECK(uvpn_register_wire_filter(&t) == 0);
	CHECK(wire_filter_find("t") == &t);
	/* again, as a second run does */
	CHECK(uvpn_register_wire_filter(&t) == 0);
	CHECK(uvpn_register_wire_filter(&t2) < 0);
	CHECK_LOG("wire filter t: registered twice");
	CHECK(uvpn_register_wire_filter(&none) < 0);
	CHECK(uvpn_register_wire_filter(&nocreate) < 0);
	CHECK(uvpn_register_wire_filter(&big) < 0);
	CHECK(uvpn_register_wire_filter(&noop) < 0);
	CHECK(uvpn_register_wire_filter(&later) < 0);
	CHECK(uvpn_register_wire_filter(NULL) < 0);
	CHECK(!wire_filter_find("none") && !wire_filter_find("n") &&
	      !wire_filter_find("b") && !wire_filter_find("i") &&
	      !wire_filter_find("l"));
}

/* absolute: dlopen() searches for a bare name */
static char stub_path[PATH_MAX], xor_path[PATH_MAX];

static void test_load(void)
{
	const struct uvpn_wire_filter *f;

	/* only the daemon loads plugins */
	unit_log_reset();
	CHECK(plugin_load(stub_path) < 0 && plugin_check(stub_path) < 0);
	CHECK_LOG("not in an application, which registers its filters");
	CHECK(plugin_open("/nonexistent/stub.so") < 0);
	setenv("STUB_PLUGIN", "null", 1);
	CHECK(plugin_open(stub_path) < 0);
	CHECK_LOG("refused to start");
	/* none of a plugin with a refused filter stays */
	setenv("STUB_PLUGIN", "bad", 1);
	CHECK(plugin_open(stub_path) < 0);
	CHECK(!wire_filter_find("stub"));
	unsetenv("STUB_PLUGIN");
	CHECK(plugin_open(stub_path) == 0);
	CHECK_LOG("plugin stub 1");
	f = wire_filter_find("stub");
	CHECK(f && f->ops->tx && f->create);
	/* loaded again, as a second run does: the same filter */
	CHECK(plugin_open(stub_path) == 0);
	CHECK(wire_filter_find("stub") == f);
}

static void test_xor(void)
{
	const char *key[] = { "0a0b", NULL }, *bad[] = { "zz", NULL };
	uint8_t buf[64] = { 0 };
	struct ldco_wire_pkt p = { .data = buf + 8, .len = 7 };
	const struct uvpn_wire_filter *f, *pad;
	void *x;

	memcpy(buf + 8, "abcdefg", 7);
	CHECK(plugin_open(xor_path) == 0);
	CHECK_LOG("plugin xor 1");
	f = wire_filter_find("xor");
	pad = wire_filter_find("xor-pad");
	CHECK(f && pad && f->destroy);
	if (!f || !pad)
		return;
	x = f->create(1, key);
	CHECK(x);
	if (!x)
		return;
	CHECK(f->ops->tx(&p, x) == LDCO_WIRE_PASS);
	CHECK(buf[8] == ('a' ^ 0x0a) && buf[9] == ('b' ^ 0x0b) &&
	      buf[10] == ('c' ^ 0x0a));
	CHECK(f->ops->rx(&p, x) == LDCO_WIRE_PASS);
	CHECK(p.len == 7 && !memcmp(p.data, "abcdefg", 7));
	f->destroy(x);
	CHECK(!f->create(1, bad));
	CHECK_LOG("xor: the key is not hex");
	CHECK(!f->create(0, bad + 1));

	/* xor-pad: max_overhead bytes more, from the room around the packet */
	x = pad->create(1, key);
	CHECK(x && pad->ops->max_overhead == 16);
	if (!x)
		return;
	p.headroom = 8;
	p.tailroom = 8;
	CHECK(pad->ops->tx(&p, x) == LDCO_WIRE_PASS);
	CHECK(p.data == buf && p.len == 7 + 16);
	CHECK(pad->ops->rx(&p, x) == LDCO_WIRE_PASS);
	CHECK(p.len == 7 && !memcmp(p.data, "abcdefg", 7));
	p.len = 15;
	CHECK(pad->ops->rx(&p, x) == LDCO_WIRE_DROP);
	pad->destroy(x);
}

int main(int argc, char **argv)
{
	unit_init();
	if ((argc > 1 && !realpath(argv[1], stub_path)) ||
	    (argc > 2 && !realpath(argv[2], xor_path)))
		exit(2);
	setup();
	RUN(test_relative);
	RUN(test_missing);
	RUN(test_not_regular);
	RUN(test_file_writable);
	RUN(test_dir_writable);
	RUN(test_ancestor_writable);
	RUN(test_symlink_resolved);
	RUN(test_symlink_middle);
	RUN(test_third_uid);
	RUN(test_root_owned);
	RUN(test_register);
	if (stub_path[0])
		RUN(test_load);
	else
		printf("SKIP: test_load (no plugin given)\n");
	if (xor_path[0])
		RUN(test_xor);
	cleanup();
	return unit_done();
}

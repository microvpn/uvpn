// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — unit tests of the link table: failover alternatives, <pull> and
 * <peer> links, the identity and trust each session gets, reload planning
 * and the inbound gate.  The daemon's source is included so its static
 * helpers are reachable.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#include "src/main.c"

#include "unit.h"

static struct args A, NA;
static struct app_ctx C;
static struct link_globals G, NG;

static int parse_into(struct args *a, const char *text)
{
	char *argv[] = { "uvpn", "--config", (char *)unit_write_file(text),
			 NULL };
	int ret = parse_args(3, argv, a);

	unlink(argv[2]);
	return ret;
}

/* A fake key pair standing for tls-crypt key @name, without reading it */
static void fake_key(struct tls_wrap_key *ini, struct tls_wrap_key *resp,
		     const char *name)
{
	strncpy((char *)ini->ka_enc, name, sizeof(ini->ka_enc));
	strncpy((char *)resp->ka_dec, name, sizeof(resp->ka_dec));
}

/* @g as loaded from @a, without reading files: a tls-crypt key's "key" is
 * its name (or inline text), an auth-user-pass only the inline one */
static void globals(struct link_globals *g, const struct args *a)
{
	memset(g, 0, sizeof(*g));
	g->a = a;
	g->have_tc = a->tls_crypt_file || a->tls_crypt_inline;
	if (a->tls_crypt_file)
		fake_key(&g->initiator_key, &g->responder_key,
			 a->tls_crypt_file);
	for (int i = 0; i < a->peer_count; i++) {
		const struct peer_id *pe = &a->peers[i];
		struct peer_key *pk = &g->peer_keys[i];

		if (pe->tls_crypt_file || pe->tls_crypt_inline) {
			fake_key(&pk->initiator_key, &pk->responder_key,
				 pe->tls_crypt_inline ? pe->tls_crypt_inline :
							pe->tls_crypt_file);
		} else {
			pk->initiator_key = g->initiator_key;
			pk->responder_key = g->responder_key;
		}
	}
	auth_creds_load(NULL, a->auth_user_pass_inline, g->auth_user,
			g->auth_pass);
}

/* A context running config @text, its links set up (never connected) as
 * at startup */
static void start(const char *text)
{
	memset(&C, 0, sizeof(C));
	if (parse_into(&A, text) < 0) {
		fprintf(stderr, "  bad test config:\n%s%s", text, unit_log);
		exit(2);
	}
	C.args = &A;
	globals(&G, &A);
	memcpy(C.peer_keys, G.peer_keys, sizeof(C.peer_keys));
	if (start_links(&C, &G) < 0) {
		fprintf(stderr, "  setup failed:\n%s", unit_log);
		exit(2);
	}
}

static int find_link(const char *label)
{
	for (int i = 0; i < MAX_REMOTES; i++)
		if (C.remotes[i].used && !strcmp(C.remotes[i].label, label))
			return i;
	return -1;
}

#define TC "tls-crypt tc.key\n"
#define RAWKEY "privkey PRIV\npubkey PUB\n"
#define X509_ID "cert node.crt\nkey node.key\n"
#define FP_A                                                                  \
	"57:4E:43:8A:37:34:C1:79:E0:63:0C:EB:DE:F0:56:C7:D2:AD:59:FA:77:6B:" \
	"FC:6C:72:F8:A5:49:ED:54:B6:56"
#define FP_B                                                                  \
	"11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:" \
	"11:11:11:11:11:11:11:11:11:11"

/* A raw-key mesh with an X.509 server and three <peer>s: one dialed with
 * two alternatives, one dialed by fingerprint, one that dials us */
#define MIXED                                                              \
	TC RAWKEY X509_ID "ca ca.crt\nifconfig 10.0.0.1\n"                    \
		       "<pull>\nname office\nremote 192.0.2.1\n"           \
		       "auth-user-pass\n<auth-user-pass>\nu\np\n"          \
		       "</auth-user-pass>\n</pull>\n"                      \
		       "<peer>\nname node-b\npubkey PUB_B\n"               \
		       "remote 192.0.2.7 1195\nremote 2001:db8::7 tcp\n"   \
		       "</peer>\n"                                         \
		       "<peer>\nname node-c\npeer-fingerprint " FP_A "\n"  \
		       "remote 192.0.2.8\n</peer>\n"                       \
		       "<peer>\nname node-d\npubkey PUB_D\n</peer>\n"

static void test_remote_label(void)
{
	char b[80];

	remote_label(b, sizeof(b), "192.0.2.1", 1194);
	CHECK(!strcmp(b, "192.0.2.1:1194"));
	remote_label(b, sizeof(b), "2001:db8::1", 443);
	CHECK(!strcmp(b, "[2001:db8::1]:443"));
	remote_label(b, sizeof(b), "vpn.example", 1);
	CHECK(!strcmp(b, "vpn.example:1"));
}

static void test_resolve_alt(void)
{
	struct args a = { .port = 1194, .proto = UVPN_PROTO_UNSET };
	struct remote_addr in = { .host = "h" }, out;

	/* nothing set: the global port, UDP */
	resolve_alt(&out, &in, UVPN_PROTO_UNSET, &a);
	CHECK(!strcmp(out.host, "h") && out.port == 1194 &&
	      out.proto == UVPN_PROTO_UDP);
	/* the global proto, then the block's, then the remote's own win */
	a.proto = UVPN_PROTO_TCP;
	resolve_alt(&out, &in, UVPN_PROTO_UNSET, &a);
	CHECK(out.proto == UVPN_PROTO_TCP);
	resolve_alt(&out, &in, UVPN_PROTO_UDP, &a);
	CHECK(out.proto == UVPN_PROTO_UDP);
	in.proto = UVPN_PROTO_TCP;
	in.port = 443;
	resolve_alt(&out, &in, UVPN_PROTO_UDP, &a);
	CHECK(out.proto == UVPN_PROTO_TCP && out.port == 443);
}

static void test_peer_link(void)
{
	struct peer_id pe = {
		.name = "node-b",
		.pubkey_b64 = "P",
		.remotes = { { .host = "h1", .port = 1 }, { .host = "h2" } },
		.remote_count = 2,
	};
	struct conn_creds cc;

	CHECK(peer_link(&pe, &cc));
	CHECK(!strcmp(cc.name, "node-b"));
	CHECK(cc.remote_count == 2);
	CHECK(!strcmp(cc.remotes[1].host, "h2") && cc.remotes[0].port == 1);
	/* no credentials of its own: the link uses the globals */
	CHECK(!cc.cert_file && !cc.tls_crypt && !cc.fp_count);

	pe.remote_count = 0;
	CHECK(!peer_link(&pe, &cc)); /* it dials us */
}

static void test_setup_links(void)
{
	start(MIXED);

	int s = find_link("office"), b = find_link("node-b"),
	    c = find_link("node-c");

	/* node-d dials us: no link */
	CHECK(s >= 0 && b >= 0 && c >= 0 && find_link("node-d") < 0);
	if (s < 0 || b < 0 || c < 0)
		return;
	CHECK(C.remotes[s].server && !C.remotes[s].has_peer);
	CHECK(!strcmp(C.remotes[s].auth_user, "u"));

	const struct remote_slot *rb = &C.remotes[b];

	CHECK(!rb->server && rb->has_peer);
	CHECK(!strcmp(rb->peer.name, "node-b"));
	CHECK(!strcmp(rb->peer.pubkey_b64, "PUB_B"));
	CHECK(rb->alt_count == 2);
	CHECK(rb->alts[0].port == 1195 && rb->alts[0].proto == UVPN_PROTO_UDP);
	CHECK(rb->alts[1].port == 1194 && rb->alts[1].proto == UVPN_PROTO_TCP);
	CHECK(!strcmp(rb->addr, "192.0.2.7:1195"));
	/* a mesh peer never gets the server credentials */
	CHECK(!rb->auth_user[0]);
	CHECK(C.remotes[c].peer.has_fp && C.remotes[c].peer.fp[0] == 0x57);
}

static void test_pull_auth_not_inherited(void)
{
	/* the global credentials go to the main server only, never to a
	 * <pull> without its own */
	start(TC X509_ID "ca c\nremote 192.0.2.1\n"
			 "<auth-user-pass>\nu\np\n</auth-user-pass>\n"
			 "<pull>\nname other\nremote 192.0.2.2\n</pull>\n"
			 "<pull>\nname own\nremote 192.0.2.3\n"
			 "<auth-user-pass>\nv\nq\n</auth-user-pass>\n</pull>\n");

	int m = find_link("192.0.2.1:1194"), o = find_link("other"),
	    w = find_link("own");

	CHECK(m >= 0 && o >= 0 && w >= 0);
	if (m < 0 || o < 0 || w < 0)
		return;
	CHECK(!strcmp(C.remotes[m].auth_user, "u"));
	CHECK(!C.remotes[o].auth_user[0] && !C.remotes[o].auth_pass[0]);
	CHECK(!strcmp(C.remotes[w].auth_user, "v"));
}

static void test_setup_remote_requirements(void)
{
	struct conn_creds cc = { .remotes = { { .host = "h" } },
				 .remote_count = 1 };
	struct remote_slot rs;

	/* a server is X.509 even on a raw-key node... */
	start(TC RAWKEY "<peer>\nname n\npubkey P\n</peer>\n");
	memset(&rs, 0, sizeof(rs));
	unit_log_reset();
	CHECK(setup_remote(&G, &rs, &cc, LINK_MAIN) < 0);
	CHECK_LOG("cert and key are required");
	/* ...while a mesh link presents the raw key */
	memset(&rs, 0, sizeof(rs));
	CHECK(setup_remote(&G, &rs, &cc, LINK_PEER) == 0);

	/* a server needs a ca or fingerprint, a mesh link its <peer>s */
	start(TC X509_ID "<peer>\nname n\npubkey P\n</peer>\n");
	memset(&rs, 0, sizeof(rs));
	unit_log_reset();
	CHECK(setup_remote(&G, &rs, &cc, LINK_MAIN) < 0);
	CHECK_LOG("ca or peer-fingerprint is required");
	memset(&rs, 0, sizeof(rs));
	CHECK(setup_remote(&G, &rs, &cc, LINK_PEER) == 0);
	CHECK(!rs.ca_file && !rs.ca_inline && !rs.fps && !rs.fp_count);
	cc.fp_count = 1;
	memset(&rs, 0, sizeof(rs));
	CHECK(setup_remote(&G, &rs, &cc, LINK_MAIN) == 0);
	CHECK(rs.fps == (const uint8_t(*)[32])cc.fps && rs.fp_count == 1);

	/* a block's trust replaces the global one whole */
	start(TC X509_ID "ca c\npeer-fingerprint " FP_A "\nremote h\n");
	cc = (struct conn_creds){ .remotes = { { .host = "h" } },
				  .remote_count = 1, .ca_file = "own" };
	memset(&rs, 0, sizeof(rs));
	CHECK(setup_remote(&G, &rs, &cc, LINK_MAIN) == 0);
	CHECK(!strcmp(rs.ca_file, "own") && !rs.fps && !rs.fp_count);
	cc.ca_file = NULL;
	cc.fp_count = 1;
	memset(&rs, 0, sizeof(rs));
	CHECK(setup_remote(&G, &rs, &cc, LINK_MAIN) == 0);
	CHECK(!rs.ca_file && !rs.ca_inline && rs.fp_count == 1);
	CHECK(rs.fps == (const uint8_t(*)[32])cc.fps);
	cc.fp_count = 0;
	memset(&rs, 0, sizeof(rs));
	CHECK(setup_remote(&G, &rs, &cc, LINK_MAIN) == 0);
	CHECK(!strcmp(rs.ca_file, "c") && rs.fp_count == 1);
	CHECK(rs.fps == (const uint8_t(*)[32])A.fps);

	/* and tls-crypt, the block's own or the global one */
	start(TC X509_ID "ca c\nremote h\n");
	G.have_tc = false;
	memset(&rs, 0, sizeof(rs));
	unit_log_reset();
	CHECK(setup_remote(&G, &rs, &cc, LINK_MAIN) < 0);
	CHECK_LOG("tls-crypt required (no global default)");
}

/* A server's RESTART or HALT decides where its link reconnects, whatever
 * tears the session down */
static void test_reconnect_pushed_end(void)
{
	static struct session sess;
	struct remote_slot *rs = &C.remotes[0];
	time_t t0 = now_secs();

	memset(&C, 0, sizeof(C));
	*rs = (struct remote_slot){
		.used = true,
		.alts = { { .host = "a", .port = 1 },
			  { .host = "b", .port = 2 } },
		.alt_count = 2,
		.order = { 0, 1 },
		.backoff = 4,
	};
	remote_select(rs, 0);
	C.slots[3] = &sess;

	/* nothing pushed: the next alternative */
	rs->slot = 3;
	schedule_reconnect(&C, 3);
	CHECK(rs->slot == -1 && rs->cur == 1 && rs->retry_at >= t0);
	CHECK(!rs->new_port);

	/* a restart: the same one, soon after a session that came up */
	rs->slot = 3;
	rs->backoff = BACKOFF_INITIAL;
	sess.pushed_end = PUSHED_END_RESTART;
	schedule_reconnect(&C, 3);
	CHECK(rs->slot == -1 && rs->cur == 1);
	CHECK(rs->retry_at - t0 <= BACKOFF_INITIAL + 1);
	CHECK(rs->new_port); /* the killed session may linger on the old */

	/* restart after restart, none coming up: later each time */
	for (int i = 0; i < 12; i++) {
		rs->slot = 3;
		schedule_reconnect(&C, 3);
	}
	CHECK(rs->cur == 1 && rs->backoff == BACKOFF_MAX);
	CHECK(rs->retry_at - t0 >= BACKOFF_MAX);

	/* a restart with "[N]": the next one */
	rs->slot = 3;
	sess.pushed_end = PUSHED_END_RESTART_NEXT;
	schedule_reconnect(&C, 3);
	CHECK(rs->slot == -1 && rs->cur == 0 && rs->new_port);

	/* a new port still due, as the old socket would not close, stays
	 * due after a session that ends otherwise */
	rs->slot = 3;
	sess.pushed_end = PUSHED_END_NONE;
	schedule_reconnect(&C, 3);
	CHECK(rs->slot == -1 && rs->cur == 1 && rs->new_port);
	rs->new_port = false; /* as a connect from a new port leaves it */

	/* a halt: none, and uvpn goes on, as with no link at all */
	rs->slot = 3;
	sess.pushed_end = PUSHED_END_HALT;
	schedule_reconnect(&C, 3);
	CHECK(rs->slot == -1 && rs->retry_at == 0 && !rs->new_port);
	CHECK(!g_stop);

	/* nor when a reconnect would fail the same way */
	rs->slot = 3;
	rs->retry_at = 1;
	sess.pushed_end = PUSHED_END_NONE;
	sess.no_reconnect = true;
	schedule_reconnect(&C, 3);
	CHECK(rs->slot == -1 && rs->retry_at == 0 && rs->cur == 1);

	memset(&C, 0, sizeof(C));
}

static void test_remote_retry(void)
{
	struct remote_slot rs = {
		.alts = { { .host = "a", .port = 1 },
			  { .host = "b", .port = 2 },
			  { .host = "c", .port = 3 } },
		.alt_count = 3,
		.order = { 0, 1, 2 },
		.backoff = 4,
	};
	time_t t0 = now_secs();

	remote_select(&rs, 0);
	CHECK(!strcmp(rs.addr, "a:1"));
	/* the next alternative at once, without backing off */
	remote_retry(&rs);
	CHECK(rs.cur == 1 && !strcmp(rs.addr, "b:2"));
	CHECK(rs.retry_at - t0 <= BACKOFF_INITIAL + 1 && rs.backoff == 4);
	remote_retry(&rs);
	CHECK(rs.cur == 2 && rs.backoff == 4);
	/* back off only on wrapping around, doubling up to the cap */
	remote_retry(&rs);
	CHECK(rs.cur == 0 && !strcmp(rs.addr, "a:1"));
	CHECK(rs.retry_at - t0 >= 4 && rs.backoff == 8);

	/* the failover order, not the configured one */
	rs.order[0] = 2;
	rs.order[1] = 0;
	rs.order[2] = 1;
	remote_select(&rs, 0);
	CHECK(!strcmp(rs.addr, "c:3"));
	remote_retry(&rs);
	CHECK(rs.cur == 1 && !strcmp(rs.addr, "a:1"));
	CHECK(remote_cur(&rs) == &rs.alts[0]);

	rs.alt_count = 1;
	rs.order[0] = 0;
	rs.backoff = BACKOFF_MAX;
	remote_retry(&rs);
	CHECK(rs.cur == 0 && rs.backoff == BACKOFF_MAX);
	CHECK(rs.retry_at - t0 >= BACKOFF_MAX);
}

static struct uvpn_peer reported[4];
static int n_reported;

static void record_peers(const struct uvpn_peer *peers, int count)
{
	n_reported = count < 4 ? count : 4;
	memcpy(reported, peers, (size_t)n_reported * sizeof(*peers));
}

/* A remote whose name is being looked up is connecting, not down */
static void test_peer_status_resolving(void)
{
	static const struct uvpn_platform_ops ops = {
		.peer_status = record_peers,
	};
	const struct uvpn_platform_ops *saved = platform;
	static struct app_ctx c;
	struct remote_slot *rs = &c.remotes[0];
	static struct args none;

	memset(&c, 0, sizeof(c));
	c.args = &none;
	rs->used = true;
	rs->slot = -1;
	snprintf(rs->label, sizeof(rs->label), "vpn.example.com:1194");
	rs->resolving = 7;
	platform = &ops;
	report_peer_status(&c, now_secs());
	CHECK(n_reported == 1 && reported[0].state == UVPN_PEER_CONNECTING);

	/* the lookup failed: down, its retry due */
	rs->resolving = 0;
	rs->retry_at = now_secs() + 5;
	report_peer_status(&c, now_secs());
	CHECK(n_reported == 1 && reported[0].state == UVPN_PEER_DOWN &&
	      reported[0].retry_secs > 0);
	platform = saved;
}

/* An unnamed link keeps its name on another alternative, and its sessions
 * log which one they dial; a named link's name is no address */
static void test_remote_via(void)
{
	const struct remote_slot *rs = &C.remotes[0];

	start(TC X509_ID "ca c\nremote h 1194\nremote h 443\n");
	CHECK(!remote_via(rs));
	remote_retry(&C.remotes[0]);
	CHECK(!strcmp(rs->label, "h:1194") && remote_via(rs) &&
	      !strcmp(remote_via(rs), "h:443"));

	start(TC X509_ID "ca c\n<pull>\nname x\nremote h 1194\n"
			 "remote h 443\n</pull>\n");
	remote_retry(&C.remotes[0]);
	CHECK(!strcmp(rs->label, "x") && !remote_via(rs));
}

static void test_remote_random(void)
{
	char conf[1024];
	size_t n = snprintf(conf, sizeof(conf), TC X509_ID "ca c\n");
	bool shuffled = false;

	for (int i = 0; i < MAX_ALTS; i++)
		n += snprintf(conf + n, sizeof(conf) - n, "remote h%d\n", i);
	snprintf(conf + n, sizeof(conf) - n, "remote-random\n");

	for (int t = 0; t < 8; t++) {
		bool seen[MAX_ALTS] = { false };
		const struct remote_slot *rs;
		struct reload_plan p;

		start(conf);
		rs = &C.remotes[0];
		CHECK(rs->alt_count == MAX_ALTS);
		/* a permutation of the alternatives... */
		for (int i = 0; i < MAX_ALTS; i++) {
			CHECK(rs->order[i] >= 0 && rs->order[i] < MAX_ALTS);
			if (rs->order[i] < 0 || rs->order[i] >= MAX_ALTS)
				break;
			CHECK(!seen[rs->order[i]]);
			seen[rs->order[i]] = true;
			if (rs->order[i] != i)
				shuffled = true;
		}
		/* ...which keeps them, and the label, in config order: a
		 * reload still recognises the link */
		CHECK(!strcmp(rs->alts[0].host, "h0"));
		CHECK(!strcmp(rs->label, "h0:1194"));
		CHECK(plan_links(&G, &p) == 0 && p.n == 1);
		CHECK(link_same(rs, &p.link[0]));
	}
	CHECK(shuffled); /* identity 8 times in a row: (1/16!)^8 */

	start(TC X509_ID "ca c\nremote h0\nremote h1\nremote h2\n");
	for (int i = 0; i < 3; i++)
		CHECK(C.remotes[0].order[i] == i);
}

/* The links config @text wants, set up against globals @g */
static void plan_text(struct reload_plan *p, const char *text)
{
	if (parse_into(&NA, text) < 0) {
		fprintf(stderr, "  bad test config:\n%s%s", text, unit_log);
		exit(2);
	}
	globals(&NG, &NA);
	CHECK(plan_links(&NG, p) == 0);
}

static void test_link_same(void)
{
	struct reload_plan p;
	struct remote_slot x;

	start(MIXED);
	plan_text(&p, MIXED);

	const struct remote_slot *rb = &C.remotes[find_link("node-b")];
	const struct remote_slot *ro = &C.remotes[find_link("office")];

	CHECK(link_same(rb, &p.link[1]) && link_same(ro, &p.link[0]));
	CHECK(!link_same(rb, &p.link[2]) && !link_same(rb, &p.link[0]));

#define DIFFERS(base, change)            \
	do {                             \
		x = *(base);             \
		change;                  \
		CHECK(!link_same(base, &x)); \
	} while (0)
	DIFFERS(rb, x.server = true);
	DIFFERS(rb, x.has_peer = false);
	DIFFERS(rb, x.remote_random = true);
	DIFFERS(rb, strcpy(x.label, "node-x"));
	DIFFERS(rb, x.alt_count = 1);
	DIFFERS(rb, x.alts[1].proto = UVPN_PROTO_UDP);
	DIFFERS(rb, x.alts[0].port = 1196);
	DIFFERS(rb, x.alts[0].host = "192.0.2.70");
	DIFFERS(rb, (x.alts[0] = rb->alts[1], x.alts[1] = rb->alts[0]));
	DIFFERS(rb, x.cert_file = "other.crt");
	DIFFERS(rb, x.key_inline = "KEY");
	DIFFERS(rb, x.initiator_key.ke_enc[5] ^= 1);
	DIFFERS(rb, x.responder_key.ka_dec[31] ^= 1);
	DIFFERS(ro, x.ca_file = "other-ca.crt");
	DIFFERS(ro, x.ca_inline = "CA");
	DIFFERS(ro, x.cert_inline = "CERT");
	DIFFERS(ro, x.key_file = "other.key");
	DIFFERS(ro, x.remote_cert_tls = true);
	DIFFERS(ro, x.auth_pass[0] = 'q');
	DIFFERS(ro, strcpy(x.auth_user, "v"));
#undef DIFFERS

	/* an unnamed link is the same on another of its alternatives */
	start(TC X509_ID "ca c\nremote h 1194\nremote h 443\n");
	remote_retry(&C.remotes[0]);
	plan_text(&p, TC X509_ID "ca c\nremote h 1194\nremote h 443\n");
	CHECK(link_same(&C.remotes[0], &p.link[0]));

	/* fingerprints by value */
	start(TC X509_ID "peer-fingerprint " FP_A "\nremote h\n");
	plan_text(&p, TC X509_ID "peer-fingerprint " FP_A "\nremote h\n");
	CHECK(C.remotes[0].fps != p.link[0].fps);
	CHECK(link_same(&C.remotes[0], &p.link[0]));
	plan_text(&p, TC X509_ID "peer-fingerprint " FP_B "\nremote h\n");
	CHECK(!link_same(&C.remotes[0], &p.link[0]));
	plan_text(&p, TC X509_ID "peer-fingerprint " FP_A "\npeer-fingerprint "
				  FP_B "\nremote h\n");
	CHECK(!link_same(&C.remotes[0], &p.link[0]));
	/* in any order */
	start(TC X509_ID "peer-fingerprint " FP_A "\npeer-fingerprint " FP_B
			 "\nremote h\n");
	plan_text(&p, TC X509_ID "peer-fingerprint " FP_B "\npeer-fingerprint "
				  FP_A "\nremote h\n");
	CHECK(link_same(&C.remotes[0], &p.link[0]));

	/* a raw-key mesh link presents no cert, a server always does */
	start(MIXED);
	CHECK(!C.remotes[find_link("node-b")].cert_file);
	CHECK(!strcmp(C.remotes[find_link("office")].cert_file, "node.crt"));
}

static void test_session_trust_server(void)
{
	struct session_cfg cfg = { 0 };
	int s;

	start(MIXED "peer-fingerprint " FP_A "\nremote-cert-tls server\n"
		    "<pull>\nname own\nremote 192.0.2.2\ncert own.crt\n"
		    "key own.key\nca own-ca.crt\npeer-fingerprint " FP_B
		    "\n</pull>\n");
	s = find_link("office");
	session_cfg_trust(&C, s, &cfg);
	/* X.509 and its own trust: no mesh identity, peers or addresses */
	CHECK(!strcmp(cfg.cert_file, "node.crt") && !cfg.privkey_b64);
	CHECK(!cfg.pubkey_b64);
	CHECK(!cfg.peers && !cfg.peer_count);
	CHECK(cfg.peer_fingerprint_count == 1 && cfg.peer_fingerprints &&
	      cfg.peer_fingerprints[0][0] == 0x57);
	CHECK(!strcmp(cfg.ca_file, "ca.crt"));
	CHECK(!cfg.local_vpn_ip4 && !cfg.local_vpn_ip6);
	CHECK(!cfg.static_peer_vpn4);
	CHECK(cfg.pull && cfg.remote_cert_tls_server);
	CHECK(cfg.auth_user && !strcmp(cfg.auth_user, "u"));
	/* the link's remote-cert-tls, as set up, whatever the options now */
	A.remote_cert_tls_server = false;
	memset(&cfg, 0, sizeof(cfg));
	session_cfg_trust(&C, s, &cfg);
	CHECK(cfg.remote_cert_tls_server);
	A.remote_cert_tls_server = true;
	C.remotes[s].remote_cert_tls = false;
	memset(&cfg, 0, sizeof(cfg));
	session_cfg_trust(&C, s, &cfg);
	CHECK(!cfg.remote_cert_tls_server);
	C.remotes[s].remote_cert_tls = true;

	/* a block's own credentials win over the globals */
	memset(&cfg, 0, sizeof(cfg));
	session_cfg_trust(&C, find_link("own"), &cfg);
	CHECK(!strcmp(cfg.cert_file, "own.crt"));
	CHECK(!strcmp(cfg.key_file, "own.key"));
	CHECK(!strcmp(cfg.ca_file, "own-ca.crt"));
	CHECK(cfg.peer_fingerprint_count == 1);
	CHECK(cfg.peer_fingerprints[0][0] == 0x11);
	CHECK(!cfg.auth_user && !cfg.auth_pass); /* no auth-user-pass */
	/* a block's fingerprints are the config's, not a transient copy */
	CHECK(C.remotes[find_link("own")].fps ==
	      (const uint8_t(*)[32])A.pulls[1].fps);
}

static void test_session_trust_peer_link(void)
{
	struct session_cfg cfg = { 0 };
	int b;

	start(MIXED "peer-fingerprint " FP_A "\nremote-cert-tls server\n");
	b = find_link("node-b");
	session_cfg_trust(&C, b, &cfg);
	/* the raw key, trusting only the dialed <peer> */
	CHECK(cfg.privkey_b64 && !strcmp(cfg.pubkey_b64, "PUB"));
	CHECK(cfg.peers == &C.remotes[b].peer);
	CHECK(cfg.peer_count && *cfg.peer_count == 1);
	/* the servers' fingerprint is no mesh trust anchor */
	CHECK(!cfg.peer_fingerprints && !cfg.peer_fingerprint_count);
	CHECK(!strcmp(cfg.local_vpn_ip4, "10.0.0.1"));
	CHECK(!cfg.pull && !cfg.remote_cert_tls_server && !cfg.auth_user);
}

static void test_session_trust_responder(void)
{
	struct session_cfg cfg = { 0 };

	start(MIXED "peer-fingerprint " FP_A "\n");
	session_cfg_trust(&C, -1, &cfg);
	/* every <peer>, counted live */
	CHECK(cfg.peers == A.peers && cfg.peer_count == &A.peer_count);
	CHECK(*cfg.peer_count == 3);
	A.peer_count = 1;
	CHECK(*cfg.peer_count == 1);
	CHECK(!cfg.peer_fingerprints && !cfg.peer_fingerprint_count);
	CHECK(cfg.privkey_b64 && !cfg.pull && !cfg.auth_user);
	CHECK(!strcmp(cfg.cert_file, "node.crt"));
}

static void test_session_trust_x509_mesh(void)
{
	struct session_cfg cfg = { 0 };

	/* an X.509 node: the server by its fingerprint, mesh peers by <peer>
	 * only, never by the server's fingerprint or CA */
	start(TC X509_ID "ca c\npeer-fingerprint " FP_A "\nremote 192.0.2.9\n"
		      "<peer>\nname n\npeer-fingerprint " FP_B "\n</peer>\n");
	session_cfg_trust(&C, find_link("192.0.2.9:1194"), &cfg);
	CHECK(cfg.pull && !cfg.peers && !cfg.peer_count);
	CHECK(cfg.peer_fingerprint_count == 1);
	CHECK(cfg.peer_fingerprints == (const uint8_t(*)[32])A.fps);
	CHECK(!strcmp(cfg.ca_file, "c"));
	memset(&cfg, 0, sizeof(cfg));
	session_cfg_trust(&C, -1, &cfg);
	CHECK(cfg.peers == A.peers && *cfg.peer_count == 1);
	CHECK(!cfg.peer_fingerprints && !cfg.peer_fingerprint_count);
	CHECK(!cfg.ca_file && !cfg.ca_inline && !cfg.privkey_b64);
	CHECK(!strcmp(cfg.cert_file, "node.crt"));
}

static void test_session_trust_keys_and_addresses(void)
{
	struct session_cfg cfg = { 0 };
	int b;

	start(TC RAWKEY X509_ID "ca c\nifconfig 10.0.0.1 10.0.0.2\n"
				"ifconfig-ipv6 fd00::1/64 fd00::2\n"
				"<peer>\nname node-b\npubkey P\nremote h\n"
				"</peer>\n");
	b = find_link("node-b");
	/* tell the link's tls-crypt keys from the <peer>s' */
	memset(C.peer_keys, 0x11, sizeof(C.peer_keys));
	memset(&C.remotes[b].initiator_key, 0x33,
	       sizeof(C.remotes[b].initiator_key));
	memset(&C.remotes[b].responder_key, 0x44,
	       sizeof(C.remotes[b].responder_key));

	session_cfg_trust(&C, b, &cfg);
	CHECK(!memcmp(&cfg.wrap_key_initiator, &C.remotes[b].initiator_key,
		      sizeof(cfg.wrap_key_initiator)));
	CHECK(!memcmp(&cfg.wrap_key_responder, &C.remotes[b].responder_key,
		      sizeof(cfg.wrap_key_responder)));
	CHECK(!strcmp(cfg.local_vpn_ip6, "fd00::1"));
	CHECK(!strcmp(cfg.static_peer_vpn4, "10.0.0.2"));
	CHECK(!strcmp(cfg.static_peer_vpn6, "fd00::2"));

	/* a responder's come from the key its first packet opens under */
	struct tls_wrap_key zero = { 0 };

	memset(&cfg, 0, sizeof(cfg));
	session_cfg_trust(&C, -1, &cfg);
	CHECK(!memcmp(&cfg.wrap_key_initiator, &zero, sizeof(zero)));
	CHECK(!memcmp(&cfg.wrap_key_responder, &zero, sizeof(zero)));
	CHECK(!strcmp(cfg.key_file, "node.key") && !cfg.key_inline);
	CHECK(!strcmp(cfg.static_peer_vpn4, "10.0.0.2"));
}

static void test_session_trust_bare_server(void)
{
	struct session_cfg cfg = { 0 };
	const struct remote_slot *rs;

	/* bare remotes are one server: failover alternatives, no 'pull' */
	start(TC X509_ID "ca c\nremote 192.0.2.1\nremote 192.0.2.2 443 tcp\n");
	CHECK(C.remote_count == 1);
	rs = &C.remotes[0];
	CHECK(rs->server && !rs->has_peer && rs->alt_count == 2);
	CHECK(!strcmp(rs->label, "192.0.2.1:1194"));
	CHECK(rs->alts[1].port == 443 && rs->alts[1].proto == UVPN_PROTO_TCP);
	session_cfg_trust(&C, 0, &cfg);
	CHECK(cfg.pull && !cfg.remote_cert_tls_server && !cfg.auth_user);
	CHECK(!strcmp(cfg.ca_file, "c"));

	/* so are <connection> blocks, each block's proto applying to its
	 * own remotes */
	start(TC X509_ID "ca c\nproto udp\n"
			 "<connection>\nremote 192.0.2.1\nproto tcp\n</connection>\n"
			 "<connection>\nremote 192.0.2.2 1195\n"
			 "remote 192.0.2.3 1196 tcp\n</connection>\n");
	CHECK(C.remote_count == 1);
	rs = &C.remotes[0];
	CHECK(rs->server && rs->alt_count == 3);
	CHECK(rs->alts[0].proto == UVPN_PROTO_TCP && rs->alts[0].port == 1194);
	CHECK(rs->alts[1].proto == UVPN_PROTO_UDP && rs->alts[1].port == 1195);
	CHECK(rs->alts[2].proto == UVPN_PROTO_TCP);
}

static void test_session_trust_rawkey_without_peers(void)
{
	struct session_cfg cfg = { 0 };

	/* with no <peer> left (the parser refuses a raw-key node without one,
	 * a reload may empty an X.509 node's list), mesh sessions trust
	 * nobody rather than the server's CA or fingerprints */
	start(TC RAWKEY X509_ID "ca c\npeer-fingerprint " FP_A "\n"
				"remote 192.0.2.9\n"
				"<peer>\nname n\npubkey P\n</peer>\n");
	A.peer_count = 0;
	session_cfg_trust(&C, -1, &cfg);
	CHECK(cfg.peer_count && *cfg.peer_count == 0);
	CHECK(!cfg.peer_fingerprints && !cfg.peer_fingerprint_count);
	CHECK(!cfg.ca_file && !cfg.ca_inline);

	start(TC X509_ID "ca c\nremote h\n<peer>\nname n\npubkey P\n"
			 "remote 192.0.2.7\n</peer>\n");
	A.peer_count = 0;
	memset(&cfg, 0, sizeof(cfg));
	session_cfg_trust(&C, -1, &cfg);
	CHECK(cfg.peer_count && *cfg.peer_count == 0 && !cfg.ca_file);
	CHECK(!cfg.peer_fingerprint_count);
	/* a <peer> link still trusts its own copy of its peer */
	memset(&cfg, 0, sizeof(cfg));
	int ln = find_link("n");

	CHECK(ln >= 0);
	if (ln < 0)
		return;
	session_cfg_trust(&C, ln, &cfg);
	CHECK(cfg.peers == &C.remotes[ln].peer);
	CHECK(*cfg.peer_count == 1 && !cfg.ca_file);
}

static void test_inbound_enabled(void)
{
	start(TC RAWKEY "<peer>\nname n\npubkey P\n</peer>\n");
	CHECK(inbound_enabled(&C));
	start(TC X509_ID "<peer>\nname n\npubkey P\n</peer>\n");
	CHECK(inbound_enabled(&C));

	/* only a <peer> may dial us: never by the servers' anchors */
	start(TC X509_ID "ca c\npeer-fingerprint " FP_A "\nremote h\n");
	CHECK(!inbound_enabled(&C));
	start(TC X509_ID "<pull>\nremote h\nca c\n</pull>\n");
	CHECK(!inbound_enabled(&C));
	start(TC RAWKEY X509_ID "ca c\nremote h\n<peer>\nname n\npubkey P\n"
				"</peer>\n");
	A.peer_count = 0; /* a reload emptied the list */
	CHECK(!inbound_enabled(&C));
}

static void test_peer_present(void)
{
	struct peer_id p[2] = {
		{ .name = "a", .pubkey_b64 = "PA", .vpn_ip4 = "10.0.0.2" },
		{ .name = "b", .fp = { 1, 2 }, .has_fp = true },
	};
	struct peer_id q;

	q = p[0];
	CHECK(peer_present(p, 2, &q));
	q.pubkey_b64 = "PX";
	CHECK(!peer_present(p, 2, &q)); /* key changed */
	q = p[0];
	q.vpn_ip4 = NULL;
	CHECK(!peer_present(p, 2, &q)); /* pin dropped */
	q = p[0];
	q.vpn_ip6 = "fd00::2";
	CHECK(!peer_present(p, 2, &q)); /* pin added */
	q = p[0];
	q.name = "c";
	CHECK(!peer_present(p, 2, &q));

	q = p[1];
	CHECK(peer_present(p, 2, &q));
	q.fp[1] = 3;
	CHECK(!peer_present(p, 2, &q)); /* fingerprint changed */
	/* a fingerprint swapped for a key, under the same name */
	q = (struct peer_id){ .name = "b", .pubkey_b64 = "PB" };
	CHECK(!peer_present(p, 2, &q));
	CHECK(!peer_present(p, 1, &p[1])); /* beyond the live count */
}

/* A pinned address is refused to every session but its <peer>'s */
static void test_owned_elsewhere(void)
{
	static struct args a = { .peer_count = 3 };
	struct session s = { .peer_vpn4_announced = true };

	a.peers[0].name = "pinned";
	a.peers[0].vpn_ip4 = "10.0.0.2";
	a.peers[0].vpn_ip6 = "fd00::2";
	a.peers[1].name = "free";
	a.peers[2].name = "v4only";
	a.peers[2].vpn_ip4 = "10.0.0.3";

	/* an unpinned <peer>, as a dialed session too, and no <peer> */
	inet_pton(AF_INET, "10.0.0.2", &s.peer_vpn4);
	snprintf(s.matched_peer_name, sizeof(s.matched_peer_name), "free");
	CHECK(!strcmp(owned_elsewhere(&a, &s), "pinned"));
	s.matched_peer_name[0] = '\0';
	CHECK(!strcmp(owned_elsewhere(&a, &s), "pinned"));
	inet_pton(AF_INET, "10.0.0.3", &s.peer_vpn4);
	CHECK(!strcmp(owned_elsewhere(&a, &s), "v4only"));
	/* its own, and one nobody pinned */
	snprintf(s.matched_peer_name, sizeof(s.matched_peer_name), "v4only");
	CHECK(!owned_elsewhere(&a, &s));
	inet_pton(AF_INET, "10.0.0.9", &s.peer_vpn4);
	CHECK(!owned_elsewhere(&a, &s));

	inet_pton(AF_INET6, "fd00::2", &s.peer_vpn6);
	CHECK(!owned_elsewhere(&a, &s));
	s.peer_vpn6_announced = true;
	CHECK(!strcmp(owned_elsewhere(&a, &s), "pinned"));

	/* an address in a network behind another <peer> */
	s.peer_vpn6_announced = false;
	a.peers[2].iroutes[0] = (struct peer_iroute){ .fam = AF_INET,
						      .net = { 10, 1, 2 },
						      .prefix = 23 };
	a.peers[2].iroute_count = 1;
	inet_pton(AF_INET, "10.1.3.9", &s.peer_vpn4);
	CHECK(!strcmp(owned_elsewhere(&a, &s), "v4only"));
	inet_pton(AF_INET, "10.1.4.9", &s.peer_vpn4);
	CHECK(!owned_elsewhere(&a, &s));
	a.peers[0].iroutes[0] = (struct peer_iroute){ .fam = AF_INET6,
						      .net = { 0xfd, 1 },
						      .prefix = 16 };
	a.peers[0].iroute_count = 1;
	inet_pton(AF_INET6, "fd01::9", &s.peer_vpn6);
	CHECK(!owned_elsewhere(&a, &s));
	s.peer_vpn6_announced = true;
	CHECK(!strcmp(owned_elsewhere(&a, &s), "pinned"));

	/* a reload dropped the <peer>s: their addresses are free again */
	a.peer_count = 0;
	CHECK(!owned_elsewhere(&a, &s));
}

/* A session of <peer> @name holding VPN IP @ip, in slot @slot */
static void hold(int slot, const char *name, const char *ip)
{
	struct session *s = calloc(1, sizeof(*s));

	if (!s)
		exit(2);
	snprintf(s->matched_peer_name, sizeof(s->matched_peer_name), "%s",
		 name);
	snprintf(s->log_name, sizeof(s->log_name), "%s", name);
	s->peer_vpn4_announced = inet_pton(AF_INET, ip, &s->peer_vpn4) == 1;
	C.slots[slot] = s;
}

#define PINS                                                        \
	TC RAWKEY "ifconfig 10.0.0.1\n"                             \
		  "<peer>\nname b\npubkey PUB_B\n</peer>\n"         \
		  "<peer>\nname c\npubkey PUB_C\n</peer>\n"         \
		  "<peer>\nname a\npubkey PUB_A\nvpn-ip 10.0.0.2\n"

static void reload_trust_text(const char *text)
{
	if (parse_into(&NA, text) < 0) {
		fprintf(stderr, "  bad test config:\n%s%s", text, unit_log);
		exit(2);
	}
	unit_log_reset();
	reload_trust(&C, &NA);
}

/* A reload drops the session holding an address it pins to, or routes
 * behind, another <peer>, and no other */
static void test_reload_trust_pins(void)
{
	start(PINS "</peer>\n");
	hold(0, "a", "10.0.0.2");
	hold(1, "b", "10.0.0.6");
	hold(2, "c", "10.0.0.9");

	reload_trust_text(PINS "</peer>\n");
	CHECK(C.slots[0] && C.slots[1] && C.slots[2]);
	CHECK(!unit_log_has("dropping session"));

	/* b's address pinned to a new <peer> */
	reload_trust_text(PINS "</peer>\n"
			  "<peer>\nname d\npubkey PUB_D\nvpn-ip 10.0.0.6\n"
			  "</peer>\n");
	CHECK(C.slots[0] && !C.slots[1] && C.slots[2]);
	CHECK_LOG("b: reload: VPN IP now another <peer>'s, dropping session");
	CHECK(!unit_log_has("a: reload:") && !unit_log_has("c: reload:"));

	/* c's address in a network now behind a */
	reload_trust_text(PINS "iroute 10.0.0.8/30\n</peer>\n");
	CHECK(C.slots[0] && !C.slots[2]);
	CHECK_LOG("c: reload: VPN IP now another <peer>'s, dropping session");
	CHECK(!unit_log_has("a: reload:"));

	session_destroy(&C, 0, false);
	memset(&C, 0, sizeof(C));
}

/* Two sessions are the same peer only by the same kind of pinned
 * identity: equal bytes as a fingerprint and as a key hash differ */
static void test_same_identity(void)
{
	struct session a = { .auth_identity_set = true,
			     .auth_id_kind = SESSION_ID_RAWKEY },
		       b = a;

	memset(a.auth_id, 5, sizeof(a.auth_id));
	memset(b.auth_id, 5, sizeof(b.auth_id));
	snprintf(a.auth_peer_name, sizeof(a.auth_peer_name), "x");
	snprintf(b.auth_peer_name, sizeof(b.auth_peer_name), "y");
	CHECK(same_identity(&a, &b));
	b.auth_id[0] = 6;
	CHECK(!same_identity(&a, &b));
	b.auth_id[0] = 5;
	b.auth_id_kind = SESSION_ID_CERT;
	CHECK(!same_identity(&a, &b));
	/* neither pinned: the <peer> name decides */
	a.auth_id_kind = b.auth_id_kind = SESSION_ID_NONE;
	CHECK(!same_identity(&a, &b));
	snprintf(b.auth_peer_name, sizeof(b.auth_peer_name), "x");
	CHECK(same_identity(&a, &b));
	b.auth_identity_set = false;
	CHECK(!same_identity(&a, &b));
}

static void test_link_adopts(void)
{
	struct session *s = calloc(1, sizeof(*s));
	struct remote_slot rs = { 0 };

	if (!s)
		exit(2);

	snprintf(s->auth_peer_name, sizeof(s->auth_peer_name), "node-b");
	CHECK(link_adopts(&rs, s)); /* any session for a plain remote */
	rs.has_peer = true;
	rs.peer.name = "node-b";
	CHECK(link_adopts(&rs, s));
	rs.peer.name = "node-c";
	CHECK(!link_adopts(&rs, s)); /* another peer at the same address */
	free(s);
}

/* Plan config @text against the running links */
static void replan(struct reload_plan *p, bool *keep, const char *text)
{
	memset(keep, 0, MAX_REMOTES * sizeof(*keep));
	plan_text(p, text);
	plan_match(&C, p, keep);
}

static void test_reload_plan_unchanged(void)
{
	bool keep[MAX_REMOTES];
	struct reload_plan p;

	start(MIXED);
	replan(&p, keep, MIXED);
	CHECK(p.n == 3);
	for (int d = 0; d < p.n; d++)
		CHECK(!p.add[d]);
	for (int i = 0; i < 3; i++)
		CHECK(keep[i]);
	/* desired order: servers, then the dialed <peer>s */
	CHECK(p.link[0].server && !p.peer[0]);
	CHECK(!p.link[1].server && p.peer[1] == &NA.peers[0]);
	CHECK(p.peer[2] == &NA.peers[1]);
	/* kept links now trust the reloaded <peer> */
	CHECK(C.remotes[find_link("node-b")].peer.name == NA.peers[0].name);
}

static void test_reload_plan_changes(void)
{
	bool keep[MAX_REMOTES];
	struct reload_plan p;

	start(MIXED);
	/* node-b's key changes (kept, refreshed), node-c stops being dialed
	 * (dropped), node-d starts being dialed (added); the office drops
	 * its auth-user-pass (replaced) */
	replan(&p, keep, TC RAWKEY X509_ID
	       "ca ca.crt\n"
	       "<pull>\nname office\nremote 192.0.2.1\n</pull>\n"
	       "<peer>\nname node-b\npubkey PUB_B2\n"
	       "remote 192.0.2.7 1195\nremote 2001:db8::7 tcp\n"
	       "</peer>\n"
	       "<peer>\nname node-c\npeer-fingerprint " FP_A "\n"
	       "</peer>\n"
	       "<peer>\nname node-d\npubkey PUB_D\n"
	       "remote 192.0.2.9\n</peer>\n");
	CHECK(p.n == 3);
	CHECK(p.add[0] && !p.add[1] && p.add[2]);
	CHECK(p.peer[2] == &NA.peers[2] && !p.link[2].server);
	CHECK(p.link[2].has_peer && !strcmp(p.link[2].peer.name, "node-d"));
	CHECK(!keep[find_link("office")] && keep[find_link("node-b")]);
	CHECK(!keep[find_link("node-c")]);
	CHECK(!strcmp(C.remotes[find_link("node-b")].peer.pubkey_b64,
		      "PUB_B2"));
}

static void test_reload_plan_kinds(void)
{
	bool keep[MAX_REMOTES];
	struct reload_plan p;

	/* the server never stands in for a <peer> link with the same label
	 * and address */
	start(TC RAWKEY X509_ID "ca c\nremote 192.0.2.7\n"
				"<peer>\nname n\npubkey P\n</peer>\n");
	replan(&p, keep, TC RAWKEY X509_ID "ca c\n<peer>\nname 192.0.2.7:1194\n"
					   "pubkey P\nremote 192.0.2.7\n</peer>\n");
	CHECK(p.n == 1 && p.add[0] && p.peer[0]);
	CHECK(!keep[0]);

	/* nor does a server stand in for a mesh peer */
	start(TC X509_ID "ca c\n<pull>\nname x\nremote 192.0.2.7\n</pull>\n");
	replan(&p, keep, TC X509_ID "<peer>\nname x\npubkey P\n"
				    "remote 192.0.2.7\n</peer>\n");
	CHECK(p.n == 1 && p.add[0] && !keep[0]);

	/* the bare server and an unnamed <pull> of the same remote are the
	 * same link while they present the same credentials, else not */
	start(TC X509_ID "ca c\nremote 192.0.2.7\n");
	replan(&p, keep, TC X509_ID "ca c\n<pull>\nremote 192.0.2.7\n</pull>\n");
	CHECK(p.n == 1 && !p.add[0] && keep[0]);
	replan(&p, keep, TC X509_ID "ca c\n<pull>\nremote 192.0.2.7\n"
				    "cert other.crt\n</pull>\n");
	CHECK(p.n == 1 && p.add[0] && !keep[0]);
}

/* A config of 15 <pull>s, one dialed <peer>, then 15 that dial us: a full
 * link table with non-dialed <peer>s after the last link */
static const char *full_table(void)
{
	static char conf[16384];
	size_t n = 0;

	n += snprintf(conf + n, sizeof(conf) - n, TC RAWKEY X509_ID "ca c\n");
	for (int i = 0; i < MAX_REMOTES - 1; i++)
		n += snprintf(conf + n, sizeof(conf) - n,
			      "<pull>\nremote 192.0.2.%d\n</pull>\n", i + 1);
	for (int i = 0; i < MAX_PEERS; i++)
		n += snprintf(conf + n, sizeof(conf) - n,
			      "<peer>\nname p%d\npubkey P%d\n%s</peer>\n", i,
			      i, i ? "" : "remote 198.51.100.1\n");
	return conf;
}

static void test_reload_plan_full_table(void)
{
	bool keep[MAX_REMOTES];
	struct reload_plan p;

	start(full_table());
	CHECK(C.remote_count == MAX_REMOTES);
	replan(&p, keep, full_table());
	CHECK(p.n == MAX_REMOTES);
	for (int d = 0; d < MAX_REMOTES; d++)
		CHECK(!p.add[d] && keep[d]);
	CHECK(p.peer[MAX_REMOTES - 1] == &NA.peers[0]);
}

static void test_reload_plan_blocks(void)
{
	bool keep[MAX_REMOTES];
	struct reload_plan p;

	/* the server's remotes: listed bare or in <connection>s, the same
	 * link; one more is a new one */
	start(TC X509_ID "ca c\nremote h1\nremote h2\n");
	CHECK(C.remotes[0].server);
	replan(&p, keep, TC X509_ID "ca c\n<connection>\nremote h1\n"
				    "</connection>\n<connection>\n"
				    "remote h2\n</connection>\n");
	CHECK(p.n == 1 && !p.add[0] && p.link[0].server && keep[0]);
	replan(&p, keep, TC X509_ID "ca c\nremote h1\nremote h2\nremote h3\n");
	CHECK(p.n == 1 && p.add[0] && !keep[0]);

	/* reordered blocks are still the same links */
	start(TC X509_ID "ca c\n<pull>\nname s1\nremote h1\n</pull>\n"
			 "<pull>\nname s2\nremote h2\n</pull>\n");
	replan(&p, keep, TC X509_ID "ca c\n"
				    "<pull>\nname s2\nremote h2\n</pull>\n"
				    "<pull>\nname s1\nremote h1\n</pull>\n");
	CHECK(p.n == 2 && !p.add[0] && !p.add[1] && keep[0] && keep[1]);

	/* a running link matches one desired link only */
	start(TC X509_ID "ca c\n<pull>\nremote h1\n</pull>\n");
	replan(&p, keep, TC X509_ID "ca c\n<pull>\nremote h1\n</pull>\n"
				    "<pull>\nremote h1\n</pull>\n");
	CHECK(p.n == 2 && !p.add[0] && p.add[1]);

	/* changed alternatives replace the link */
	start(TC X509_ID "ca c\n<pull>\nname s\nremote h1\nremote h2\n"
			 "</pull>\n");
	replan(&p, keep, TC X509_ID "ca c\n<pull>\nname s\nremote h1\n"
				    "remote h3\n</pull>\n");
	CHECK(p.n == 1 && p.add[0] && !keep[0]);
}

/* What a link inherits from the global options: a change replaces the
 * links that use it, and only those */
static void test_reload_plan_globals(void)
{
#define SRV X509_ID "ifconfig 10.0.0.1\nremote 192.0.2.1\n"
#define PULL "<pull>\nname own\nremote 192.0.2.2\ncert o.crt\nkey o.key\n" \
	     "ca o.ca\n</pull>\n"
#define PEER "<peer>\nname n\npubkey P\nremote 192.0.2.3\n</peer>\n"
	static const struct {
		const char *conf;
		bool srv, pull, peer; /* kept */
	} cases[] = {
		{ TC SRV "ca c\n" PULL PEER, true, true, true },
		/* the servers' trust */
		{ TC SRV "ca c2\n" PULL PEER, false, true, true },
		{ TC SRV "peer-fingerprint " FP_A "\n" PULL PEER, false, true,
		  true },
		/* the global port and proto */
		{ TC SRV "ca c\nport 1195\n" PULL PEER, false, false, false },
		{ TC SRV "ca c\nproto tcp\n" PULL PEER, false, false, false },
		/* failover order */
		{ TC SRV "ca c\nremote-random\n" PULL PEER, false, true, true },
		/* the global tls-crypt key */
		{ "tls-crypt tc2.key\n" SRV "ca c\n" PULL PEER, false, false,
		  false },
		/* the global auth-user-pass: the main server only */
		{ TC SRV "ca c\n<auth-user-pass>\nu\np\n</auth-user-pass>\n"
			 PULL PEER, false, true, true },
		/* the identity presented */
		{ TC "cert node2.crt\nkey node.key\nifconfig 10.0.0.1\n"
		     "remote 192.0.2.1\nca c\n" PULL PEER, false, true, false },
		/* servers only must present a server cert */
		{ TC SRV "ca c\nremote-cert-tls server\n" PULL PEER, false,
		  false, true },
	};
	bool keep[MAX_REMOTES];
	struct reload_plan p;

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		start(cases[0].conf);
		replan(&p, keep, cases[i].conf);
		CHECK(p.n == 3);
		CHECK(keep[0] == cases[i].srv && keep[1] == cases[i].pull &&
		      keep[2] == cases[i].peer);
		if (keep[0] != cases[i].srv || keep[1] != cases[i].pull ||
		    keep[2] != cases[i].peer)
			fprintf(stderr, "  case %zu: %d %d %d\n", i, keep[0],
				keep[1], keep[2]);
	}
#undef SRV
#undef PULL
#undef PEER
}

static void test_reload_plan_rawkey_identity(void)
{
	bool keep[MAX_REMOTES];
	struct reload_plan p;

	/* a raw-key node's <peer> links do not show the cert: a new one
	 * replaces the server only */
	start(TC RAWKEY X509_ID "ca c\nifconfig 10.0.0.1\nremote 192.0.2.1\n"
		"<peer>\nname n\npubkey P\nremote 192.0.2.3\n</peer>\n");
	replan(&p, keep, TC RAWKEY "cert node2.crt\nkey node.key\nca c\n"
				   "ifconfig 10.0.0.1\nremote 192.0.2.1\n"
				   "<peer>\nname n\npubkey P\n"
				   "remote 192.0.2.3\n</peer>\n");
	CHECK(p.n == 2 && !keep[0] && keep[1]);
}

static void test_plan_links_fails(void)
{
	struct reload_plan p;

	/* a link that cannot be set up fails the whole plan, whose links
	 * set up so far are wiped */
	CHECK(parse_into(&NA, TC X509_ID "ca c\nremote h0\n"
					 "<auth-user-pass>\nu\nsecret\n"
					 "</auth-user-pass>\n"
					 "<pull>\nremote h\n"
					 "tls-crypt /nonexistent.key\n</pull>\n") ==
	      0);
	globals(&NG, &NA);
	unit_log_reset();
	CHECK(plan_links(&NG, &p) < 0);
	CHECK_LOG("failed to load tls-crypt key");
	CHECK(!strcmp(p.link[0].auth_pass, "secret"));
	plan_wipe(&p);
	CHECK(!p.link[0].auth_pass[0] && !p.link[0].alt_count);
}

static void test_reload_restart_option(void)
{
	static const struct {
		const char *conf, *opt;
	} cases[] = {
		{ "", NULL },
		{ "keepalive 5 30\nreneg-sec 60\nredirect-gateway def1\n"
		  "remote-cert-tls server\ncert other.crt\n", NULL },
		{ "dev tun9\n", "dev" },
		{ "port 1195\n", "port" },
		{ "proto tcp\n", "proto" },
		{ "ifconfig 10.0.0.9\n", "ifconfig" },
		{ "ifconfig 10.0.0.1 10.0.0.2\n", "ifconfig" },
		{ "ifconfig-ipv6 fd00::1/64\n", "ifconfig-ipv6" },
		{ "privkey OTHER\n", "privkey" },
		/* derived from privkey: no identity change */
		{ "pubkey OTHER\n", NULL },
	};
	char conf[512];

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		start(TC RAWKEY X509_ID "ca c\nifconfig 10.0.0.1\n"
			"remote h\n<peer>\nname n\npubkey P\n</peer>\n");
		snprintf(conf, sizeof(conf),
			 TC RAWKEY X509_ID "ca c\nifconfig 10.0.0.1\nremote h\n"
			 "<peer>\nname n\npubkey P\n</peer>\n%s",
			 cases[i].conf);
		CHECK(parse_into(&NA, conf) == 0);

		const char *opt = reload_restart_option(&A, &NA);

		CHECK(cases[i].opt ? opt && !strcmp(opt, cases[i].opt) : !opt);
	}

	/* no dev configured: the name uvpn picked is no change, a configured
	 * one is
	 */
	static const char base[] = TC X509_ID "ca c\nremote h\n";

	start(base);
	A.dev = "uvpn0";
	CHECK(parse_into(&NA, base) == 0);
	CHECK(!reload_restart_option(&A, &NA));
	snprintf(conf, sizeof(conf), "%sdev uvpn0\n", base);
	CHECK(parse_into(&NA, conf) == 0);
	CHECK(reload_restart_option(&A, &NA) &&
	      !strcmp(reload_restart_option(&A, &NA), "dev"));
}

static void test_keep_config(void)
{
	int n = (int)(sizeof(C.kept) / sizeof(C.kept[0])) + 2;

	start(TC X509_ID "ca c\nremote h\n");
	/* each applied reload's buffers, beyond the fixed slots too */
	for (int i = 0; i < n; i++) {
		CHECK(parse_into(&NA, TC X509_ID "ca c\nremote h\n") == 0);
		keep_config(&C, &NA);
	}
	CHECK(C.kept_count + C.kept_more_count == n && C.kept_more);
	CHECK(C.kept[0].count == 1 && C.kept[0].file[0].data);
	CHECK(C.kept_more[1].count == 1 && C.kept_more[1].file[0].data);
	release_kept(&C);
	CHECK(!C.kept_count && !C.kept_more_count && !C.kept_more);
	CHECK(!C.kept[0].file[0].data);
}

static void test_reload_adopt_options(void)
{
	start(TC X509_ID "ca c\nremote h\n");
	CHECK(parse_into(&NA, TC "cert n2.crt\nkey n2.key\nca c\nremote h\n"
				 "keepalive 5 30\nreneg-sec 60\n"
				 "redirect-gateway def1 ipv6\n"
				 "remote-cert-tls server\n") == 0);
	reload_adopt_options(&A, &NA);
	CHECK(A.keepalive_interval == 5 && A.keepalive_timeout == 30);
	CHECK(A.reneg_sec == 60 && A.redirect_gw4 && A.redirect_gw6);
	CHECK(A.remote_cert_tls_server);
	CHECK(!strcmp(A.cert_file, "n2.crt") && !strcmp(A.key_file, "n2.key"));
	/* trust and links are not its business */
	CHECK(!strcmp(A.ca_file, "c") && A.remote_count == 1);
}

static void test_slot_inbound(void)
{
	start(MIXED);
	C.remotes[find_link("node-b")].slot = 3;
	CHECK(!slot_inbound(&C, 3));
	CHECK(slot_inbound(&C, 4));
	/* a removed link owns nothing */
	C.remotes[find_link("node-b")].used = false;
	CHECK(slot_inbound(&C, 3));
}

static void test_keys_valid(void)
{
	struct args a = { 0 };

	CHECK(keys_valid(&a));
	a.privkey_b64 = "not base64!";
	unit_log_reset();
	CHECK(!keys_valid(&a));
	CHECK_LOG("privkey: not a 44-character base64 key");
	a.privkey_b64 = NULL;
	a.peer_count = 2;
	a.peers[0] = (struct peer_id){ .name = "f", .has_fp = true };
	a.peers[1] = (struct peer_id){ .name = "k", .pubkey_b64 = "bogus!" };
	unit_log_reset();
	CHECK(!keys_valid(&a));
	CHECK_LOG("<peer> 'k': not a 44-character base64 key");
}

/* A real key (seed 00..1f) and its pin, and another node's pin */
#define SEED_00 "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
#define PIN_00 "uLYhMb++hEM++yJz1/W4f3oihUos/TZvwq6thtg3xS0="
#define PIN_OTHER "vNYWfk25I0s3H9xDFDf85W8nt7yB3JcT0Wf55JzSc4Q="

/* Our own pubkey is optional; when stated it must be privkey's */
static void test_keys_valid_own_pubkey(void)
{
	struct args a = { .privkey_b64 = SEED_00 };

	CHECK(keys_valid(&a));
	a.pubkey_b64 = PIN_00;
	CHECK(keys_valid(&a));
	a.pubkey_b64 = PIN_OTHER;
	unit_log_reset();
	CHECK(!keys_valid(&a));
	CHECK_LOG("pubkey does not match privkey");
	a.pubkey_b64 = "short";
	unit_log_reset();
	CHECK(!keys_valid(&a));
	CHECK_LOG("pubkey: not a 44-character base64 key");
}

/* The 44-character values may not stand in for one another */
static void test_keys_valid_mixups(void)
{
	struct args a;
	const char *seed2 = "AQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

#define BASE()                                                            \
	do {                                                              \
		a = (struct args){ .privkey_b64 = SEED_00,                \
				   .tls_crypt_file = seed2,               \
				   .peer_count = 1, .pull_count = 1 };    \
		a.peers[0] = (struct peer_id){ .name = "b",               \
					       .pubkey_b64 = PIN_OTHER }; \
		a.pulls[0] = (struct conn_creds){ .name = "srv" };        \
		unit_log_reset();                                         \
	} while (0)

	BASE();
	CHECK(keys_valid(&a));

	BASE();
	a.tls_crypt_file = SEED_00;
	CHECK(!keys_valid(&a));
	CHECK_LOG("tls-crypt: the tls-crypt key is our privkey");

	/* the same bytes spelled another way (spare low bits set) */
	BASE();
	a.tls_crypt_file = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9=";
	CHECK(!keys_valid(&a));
	CHECK_LOG("tls-crypt: the tls-crypt key is our privkey");

	/* our pubkey, derived even when not stated */
	BASE();
	a.tls_crypt_file = PIN_00;
	CHECK(!keys_valid(&a));
	CHECK_LOG("tls-crypt: the tls-crypt key is our pubkey");

	BASE();
	a.tls_crypt_file = PIN_OTHER;
	CHECK(!keys_valid(&a));
	CHECK_LOG("tls-crypt: the tls-crypt key is the pubkey of <peer> 'b'");

	BASE();
	a.peers[0].tls_crypt_file = SEED_00;
	CHECK(!keys_valid(&a));
	CHECK_LOG("<peer> 'b': the tls-crypt key is our privkey");

	BASE();
	a.peers[0].tls_crypt_file = PIN_OTHER;
	CHECK(!keys_valid(&a));
	CHECK_LOG("<peer> 'b': the tls-crypt key is the pubkey of <peer> 'b'");

	BASE();
	a.pulls[0].tls_crypt = PIN_00;
	CHECK(!keys_valid(&a));
	CHECK_LOG("<pull> 'srv': the tls-crypt key is our pubkey");

	BASE();
	a.peers[0].pubkey_b64 = SEED_00;
	CHECK(!keys_valid(&a));
	CHECK_LOG("<peer> 'b': the pubkey is our privkey");

	/* without raw keys, a tls-crypt key may still not be a pin */
	BASE();
	a.privkey_b64 = NULL;
	a.tls_crypt_file = PIN_OTHER;
	CHECK(!keys_valid(&a));
	CHECK_LOG("the tls-crypt key is the pubkey of <peer> 'b'");
#undef BASE
}

static void test_tun_addrs(void)
{
	struct args a = { 0 };
	char v4[INET_ADDRSTRLEN], v6[INET6_ADDRSTRLEN];

	/* a daemon's: the static ones only */
	tun_addrs(&a, v4, sizeof(v4), v6, sizeof(v6));
	CHECK(!*v4 && !*v6);
	a.local_vpn4 = "10.89.0.1";
	tun_addrs(&a, v4, sizeof(v4), v6, sizeof(v6));
	CHECK(!strcmp(v4, "10.89.0.1") && !*v6);

	/* a managed tun's: a placeholder for a family without one */
	platform_use_managed_tun();
	a.local_vpn4 = NULL;
	tun_addrs(&a, v4, sizeof(v4), v6, sizeof(v6));
	CHECK(!strcmp(v4, "192.0.0.8") && !strcmp(v6, "fd00:6e:706e::1"));
	a.local_vpn4 = "10.89.0.1";
	tun_addrs(&a, v4, sizeof(v4), v6, sizeof(v6));
	CHECK(!strcmp(v4, "10.89.0.1") && !strcmp(v6, "fd00:6e:706e::1"));
	a.local_vpn6 = "fd89::1";
	a.local_vpn4 = NULL;
	tun_addrs(&a, v4, sizeof(v4), v6, sizeof(v6));
	CHECK(!strcmp(v4, "192.0.0.8") && !strcmp(v6, "fd89::1"));
	uvpn_set_platform_ops(NULL);
}

static void test_pull_remote_cert_tls_link(void)
{
	struct session_cfg cfg;

	/* a <pull> may ask for it alone; the global one covers all servers */
	start(TC X509_ID "ca c\nremote 192.0.2.1\n"
			 "<pull>\nname p\nremote 192.0.2.2\n"
			 "remote-cert-tls server\n</pull>\n");
	CHECK(!C.remotes[0].remote_cert_tls);
	CHECK(C.remotes[find_link("p")].remote_cert_tls);
	memset(&cfg, 0, sizeof(cfg));
	session_cfg_trust(&C, find_link("p"), &cfg);
	CHECK(cfg.remote_cert_tls_server);
	start(TC X509_ID "ca c\nremote 192.0.2.1\nremote-cert-tls server\n"
			 "<pull>\nname p\nremote 192.0.2.2\n</pull>\n");
	CHECK(C.remotes[0].remote_cert_tls);
	CHECK(C.remotes[find_link("p")].remote_cert_tls);
}

/* A tls-crypt key in the stock static-key text format, its bytes
 * counting up from @seed */
static const char *tc_key_seeded(int seed)
{
	static char key[1024];
	size_t n = 0;

	n += snprintf(key + n, sizeof(key) - n,
		      "-----BEGIN OpenVPN Static key V1-----\n");
	for (int l = 0; l < 16; l++) {
		for (int i = 0; i < 16; i++)
			n += snprintf(key + n, sizeof(key) - n, "%02x",
				      (seed + l * 16 + i) & 0xff);
		n += snprintf(key + n, sizeof(key) - n, "\n");
	}
	snprintf(key + n, sizeof(key) - n,
		 "-----END OpenVPN Static key V1-----\n");
	return key;
}

static const char *tc_key_text(void)
{
	return tc_key_seeded(0);
}

/* A fresh self-signed P-256 cert and its key, as PEM files */
static void pem_pair(char *crt, size_t crtlen, char *key, size_t keylen)
{
	EVP_PKEY *k = EVP_EC_gen("P-256");
	X509 *x = X509_new();
	BIO *b = BIO_new(BIO_s_mem());
	char *p, *s;
	long n;

	X509_set_version(x, 2);
	ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
	X509_gmtime_adj(X509_getm_notBefore(x), 0);
	X509_gmtime_adj(X509_getm_notAfter(x), 3600);
	X509_NAME_add_entry_by_txt(X509_get_subject_name(x), "CN", MBSTRING_ASC,
				   (const unsigned char *)"unit", -1, -1, 0);
	X509_set_issuer_name(x, X509_get_subject_name(x));
	X509_set_pubkey(x, k);
	X509_sign(x, k, EVP_sha256());

	PEM_write_bio_X509(b, x);
	n = BIO_get_mem_data(b, &p);
	s = strndup(p, (size_t)n);
	snprintf(crt, crtlen, "%s", unit_write_file(s));
	free(s);
	BIO_reset(b);
	PEM_write_bio_PrivateKey(b, k, NULL, NULL, 0, NULL, NULL);
	n = BIO_get_mem_data(b, &p);
	s = strndup(p, (size_t)n);
	snprintf(key, keylen, "%s", unit_write_file(s));
	free(s);
	BIO_free(b);
	X509_free(x);
	EVP_PKEY_free(k);
}

static char **check_argv;
static int check_argc;

static int run_check(void)
{
	return uvpn_run(check_argc, check_argv);
}

static void test_check_config(void)
{
	char conf[2048], tc[96], out[512], crt[96], key[96];

	snprintf(tc, sizeof(tc), "%s", unit_write_file(tc_key_text()));
	pem_pair(crt, sizeof(crt), key, sizeof(key));

	/* valid: 0, its warnings captured, nothing logged */
	snprintf(conf, sizeof(conf),
		 "client\ntls-crypt %s\ncert %s\nkey %s\nca %s\nremote h\n",
		 tc, crt, key, crt);
	unit_log_reset();
	CHECK(uvpn_check_config(unit_write_file(conf), out, sizeof(out)) == 0);
	CHECK(strstr(out, "ignoring unsupported option 'client'"));
	CHECK(!unit_log[0]);
	/* no buffer: the messages are dropped, not logged */
	CHECK(uvpn_check_config(unit_write_file(conf), NULL, 0) == 0);
	CHECK(!unit_log[0]);

	/* each PEM file is read: the global ones, and a <pull>'s */
	snprintf(conf, sizeof(conf),
		 "tls-crypt %s\ncert %s\nkey %s\nca %s\nremote h\n",
		 tc, crt, crt, crt);
	CHECK(uvpn_check_config(unit_write_file(conf), out, sizeof(out)) < 0);
	CHECK(strstr(out, "unreadable key"));
	snprintf(conf, sizeof(conf),
		 "tls-crypt %s\ncert %s\nkey %s\nca %s\nremote h\n",
		 tc, key, key, crt);
	CHECK(uvpn_check_config(unit_write_file(conf), out, sizeof(out)) < 0);
	CHECK(strstr(out, "unreadable cert"));
	snprintf(conf, sizeof(conf),
		 "tls-crypt %s\ncert %s\nkey %s\nca %s\nremote h\n"
		 "<pull>\nname p\nremote h2\nca /nonexistent.crt\n</pull>\n",
		 tc, crt, key, crt);
	CHECK(uvpn_check_config(unit_write_file(conf), out, sizeof(out)) < 0);
	CHECK(strstr(out, "p: unreadable ca /nonexistent.crt"));
	/* fingerprints replace the ca, which is then never read */
	snprintf(conf, sizeof(conf),
		 "tls-crypt %s\ncert %s\nkey %s\nca /nonexistent.crt\n"
		 "peer-fingerprint " FP_A "\nremote h\n", tc, crt, key);
	CHECK(uvpn_check_config(unit_write_file(conf), out, sizeof(out)) == 0);
	/* an unused global identity is not read; the inbound one is */
	snprintf(conf, sizeof(conf),
		 "tls-crypt %s\ncert /nonexistent.crt\nkey %s\nca %s\n"
		 "<pull>\nremote h\ncert %s\nkey %s\n</pull>\n",
		 tc, key, crt, crt, key);
	CHECK(uvpn_check_config(unit_write_file(conf), out, sizeof(out)) == 0);
	snprintf(conf, sizeof(conf),
		 "tls-crypt %s\ncert /nonexistent.crt\nkey %s\n"
		 "ifconfig 10.0.0.1\n<peer>\nname n\n"
		 "peer-fingerprint " FP_A "\n</peer>\n", tc, key);
	CHECK(uvpn_check_config(unit_write_file(conf), out, sizeof(out)) < 0);
	CHECK(strstr(out, "inbound: unreadable cert /nonexistent.crt"));
	CHECK(uvpn_check_config(NULL, out, sizeof(out)) < 0);
	CHECK(strstr(out, "no config file"));
	CHECK(!unit_log[0]);

	/* a link that cannot be set up */
	snprintf(conf, sizeof(conf),
		 "tls-crypt %s\n" X509_ID "ca c\nremote h\n"
		 "<pull>\nremote h2\ntls-crypt /nonexistent.key\n</pull>\n",
		 tc);
	CHECK(uvpn_check_config(unit_write_file(conf), out, sizeof(out)) < 0);
	CHECK(strstr(out, "failed to load tls-crypt key"));

	/* the global tls-crypt key, a raw key, the parser */
	CHECK(uvpn_check_config(unit_write_file(TC X509_ID "ca c\nremote h\n"),
				out, sizeof(out)) < 0);
	CHECK(strstr(out, "failed to load tls-crypt key"));
	snprintf(conf, sizeof(conf),
		 "tls-crypt %s\n" RAWKEY "ifconfig 10.0.0.1\n"
		 "<peer>\nname n\npubkey P\n</peer>\n", tc);
	CHECK(uvpn_check_config(unit_write_file(conf), out, sizeof(out)) < 0);
	CHECK(strstr(out, "privkey: not a 44-character base64 key"));
	CHECK(uvpn_check_config(unit_write_file("bogus-line\n<pull>\n"), out,
				sizeof(out)) < 0);
	CHECK(strstr(out, "unterminated <pull> block"));
	CHECK(uvpn_check_config("/nonexistent.conf", out, sizeof(out)) < 0);
	CHECK(out[0]);
	CHECK(!unit_log[0]);
	/* the capture ends with the check */
	logmsg("after the check\n");
	CHECK_LOG("after the check");
	CHECK(!strstr(out, "after the check"));

	/* --check: the same of a command line, printed; 1 if refused */
	char *ok[] = { "uvpn", "--check", "--tls-crypt", tc, "--cert", crt,
		       "--key", key, "--ca", crt, "--remote", "h", NULL };
	char *bad[] = { "uvpn", "--check", "--tls-crypt", tc, "--cert", crt,
			"--key", crt, "--ca", crt, "--remote", "h", NULL };

	const char *said;
	int ret;

	check_argc = 12;
	check_argv = ok;
	unit_log_reset();
	said = unit_capture_stdout(run_check, &ret);
	CHECK(ret == 0 && !said[0]);
	check_argv = bad;
	said = unit_capture_stdout(run_check, &ret);
	CHECK(ret == 1 && strstr(said, "unreadable key"));
	CHECK(!unit_log[0]);
	/* 2: not checked, its config could not be read */
	char *unread[] = { "uvpn", "--check", "--config", "/nonexistent.conf",
			   NULL };

	check_argc = 4;
	check_argv = unread;
	said = unit_capture_stdout(run_check, &ret);
	CHECK(ret == 2 && strstr(said, "/nonexistent.conf"));
	/* a file it names is its own fault */
	unread[3] = (char *)unit_write_file("config /nonexistent.conf\n");
	(void)unit_capture_stdout(run_check, &ret);
	CHECK(ret == 1);
	unlink(tc);
	unlink(crt);
	unlink(key);
}

static void *wire_stub_create(int argc, const char *const *argv)
{
	(void)argc;
	(void)argv;
	return &unit_failures;
}

static enum ldco_wire_verdict wire_stub_pkt(struct ldco_wire_pkt *p,
					    void *user)
{
	(void)p;
	(void)user;
	return LDCO_WIRE_PASS;
}

static const struct ldco_wire_ops wire_stub_ops = {
	.size = sizeof(wire_stub_ops),
	.tx = wire_stub_pkt,
};

static const struct uvpn_wire_filter wire_stub = {
	sizeof(wire_stub), "stub", &wire_stub_ops, wire_stub_create, NULL,
};

/* An application's filters are checked by name; it loads no plugin */
static void test_check_config_wire(void)
{
	char conf[1024], tc[96], out[512], crt[96], key[96], id[512];

	snprintf(tc, sizeof(tc), "%s", unit_write_file(tc_key_text()));
	pem_pair(crt, sizeof(crt), key, sizeof(key));
	snprintf(id, sizeof(id), "tls-crypt %s\ncert %s\nkey %s\nca %s\n",
		 tc, crt, key, crt);
	CHECK(uvpn_register_wire_filter(&wire_stub) == 0);
	snprintf(conf, sizeof(conf),
		 "%sremote h\nwire-filter stub\n"
		 "<pull>\nremote h2\nwire-filter none\n</pull>\n", id);
	CHECK(uvpn_check_config(unit_write_file(conf), out, sizeof(out)) == 0);
	snprintf(conf, sizeof(conf),
		 "%sremote h\n<pull>\nremote h2\nwire-filter nosuch 1\n</pull>\n",
		 id);
	CHECK(uvpn_check_config(unit_write_file(conf), out, sizeof(out)) < 0);
	CHECK(strstr(out, "wire-filter nosuch: no such filter"));
	snprintf(conf, sizeof(conf),
		 "%sremote h\nwire-plugin /bin/sh\nwire-filter stub\n", id);
	CHECK(uvpn_check_config(unit_write_file(conf), out, sizeof(out)) < 0);
	CHECK(strstr(out, "wire-plugin /bin/sh: not in an application"));
	unlink(tc);
	unlink(crt);
	unlink(key);
}

/* The tun uvpn owns keeps the 1280 bytes IPv6 needs, overhead taken off */
static void test_wire_mtu(void)
{
	struct ldco_wire_ops ops = wire_stub_ops;
	struct uvpn_wire_filter f = wire_stub;

	f.ops = &ops;
	memset(&C, 0, sizeof(C));
	C.wire[0].f = &f;
	C.wire_count = 1;
	ops.max_overhead = WIRE_TUN_MTU - 1280;
	CHECK(wire_mtu_ok(&C, WIRE_TUN_MTU));
	ops.max_overhead++;
	unit_log_reset();
	CHECK(!wire_mtu_ok(&C, WIRE_TUN_MTU));
	CHECK_LOG("wire filters adding 137 bytes leave a tun MTU of 1279, under the 1280 IPv6 needs");
	memset(&C, 0, sizeof(C));
}

/* A mesh of three <peer>s, loaded for real: b with its own key file, c
 * with its own inline key, d on the global key */
static void peer_key_mesh(char *gk, char *bk, size_t n)
{
	char conf[4096], cpem[1024];

	snprintf(gk, n, "%s", unit_write_file(tc_key_seeded(0)));
	snprintf(bk, n, "%s", unit_write_file(tc_key_seeded(50)));
	snprintf(cpem, sizeof(cpem), "%s", tc_key_seeded(100));
	snprintf(conf, sizeof(conf),
		 "tls-crypt %s\n" RAWKEY
		 "<peer>\nname b\npubkey PB\ntls-crypt %s\n</peer>\n"
		 "<peer>\nname c\npubkey PC\n<tls-crypt>\n%s</tls-crypt>\n"
		 "</peer>\n"
		 "<peer>\nname d\npubkey PD\n</peer>\n"
		 "<peer>\nname e\npubkey PE\ntls-crypt %s\n</peer>\n",
		 gk, bk, cpem, bk);
	memset(&C, 0, sizeof(C));
	CHECK(parse_into(&A, conf) == 0);
	CHECK(link_globals_load(&G, &A) == 0);
	C.args = &A;
	memcpy(C.peer_keys, G.peer_keys, sizeof(C.peer_keys));
}

static void test_peer_keys_load(void)
{
	char gk[96], bk[96], conf[512];
	struct tls_wrap_key ini, resp;

	peer_key_mesh(gk, bk, sizeof(gk));
	/* each key is first held by: b, c, d (the global one), b again */
	CHECK(G.peer_keys[0].first == 0 && G.peer_keys[1].first == 1 &&
	      G.peer_keys[2].first == 2 && G.peer_keys[3].first == 0);
	/* b: its own file, in both views */
	CHECK(tls_wrap_key_load_both_auto(bk, &ini, &resp) == 0);
	CHECK(wrap_key_eq(&G.peer_keys[0].initiator_key, &ini));
	CHECK(wrap_key_eq(&G.peer_keys[0].responder_key, &resp));
	CHECK(!wrap_key_eq(&G.peer_keys[0].responder_key, &G.responder_key));
	/* c: its own inline one */
	CHECK(tls_wrap_key_load_both_mem(tc_key_seeded(100), &ini, &resp) == 0);
	CHECK(wrap_key_eq(&G.peer_keys[1].responder_key, &resp));
	/* d: the global one */
	CHECK(wrap_key_eq(&G.peer_keys[2].initiator_key, &G.initiator_key));
	CHECK(wrap_key_eq(&G.peer_keys[2].responder_key, &G.responder_key));

	/* an own key that cannot be read fails the config */
	snprintf(conf, sizeof(conf),
		 "tls-crypt %s\n" RAWKEY
		 "<peer>\nname b\npubkey PB\ntls-crypt /nonexistent.key\n"
		 "</peer>\n",
		 gk);
	CHECK(parse_into(&A, conf) == 0);
	CHECK(link_globals_load(&G, &A) < 0);
	CHECK_LOG("<peer> b: failed to load tls-crypt key");

	/* no global key: every <peer> must have its own */
	snprintf(conf, sizeof(conf),
		 RAWKEY "<peer>\nname b\npubkey PB\ntls-crypt %s\n</peer>\n",
		 bk);
	CHECK(parse_into(&A, conf) == 0);
	CHECK(link_globals_load(&G, &A) == 0 && !G.have_tc);
	unlink(gk);
	unlink(bk);
}

/* A HARD_RESET_CLIENT_V2 as a peer dialing us sends it under @key, with
 * @extra bytes of payload */
static size_t reset_sized(const struct tls_wrap_key *key, uint8_t *out,
			  size_t n, size_t extra)
{
	struct tls_crypt_pid pid = { 0 };
	const uint8_t plain[1 + SESSION_ID_SIZE + 512] = {
		P_CONTROL_HARD_RESET_CLIENT_V2 << 3, 1, 2, 3, 4, 5, 6, 7, 8,
	};
	int len = tls_crypt_wrap(key, &pid, plain, 1 + SESSION_ID_SIZE + extra,
				 out, n);

	CHECK(len > 0);
	return len > 0 ? (size_t)len : 0;
}

static size_t reset_under(const struct tls_wrap_key *key, uint8_t *out,
			  size_t n)
{
	return reset_sized(key, out, n, 12);
}

static void test_bucket(void)
{
	struct bucket b = { 0 };

	/* empty at first; refills at the rate, up to the burst */
	CHECK(!bucket_take(&b, 0, 10, 20, 1));
	CHECK(bucket_take(&b, 100, 10, 20, 1)); /* 100 ms = 1 token */
	CHECK(!bucket_take(&b, 100, 10, 20, 1));
	CHECK(bucket_take(&b, 100000, 10, 20, 20));
	CHECK(!bucket_take(&b, 100000, 10, 20, 1));
	/* a clock going back refills nothing */
	CHECK(!bucket_take(&b, 50000, 10, 20, 1));
	CHECK(bucket_take(&b, 50100, 10, 20, 1));
	/* a refusal is logged at most once a minute */
	CHECK(bucket_warn(&b, 1000));
	CHECK(!bucket_warn(&b, 60999));
	CHECK(bucket_warn(&b, 61000));
}

/* Inbound handshakes are started at a bounded rate */
static void test_responder_start_rate(void)
{
	struct app_ctx c = { 0 };
	int64_t t = 1000000;
	int n = 0;

	while (responder_start_allowed(&c, t))
		n++;
	CHECK(n == RESPONDER_START_BURST);
	CHECK_LOG("too many inbound handshakes, dropping some");
	CHECK(!responder_start_allowed(&c, t + 1000 / RESPONDER_START_RATE - 1));
	CHECK(responder_start_allowed(&c, t + 1000 / RESPONDER_START_RATE + 1));
	/* the warning is not repeated within the minute */
	unit_log_reset();
	CHECK(!responder_start_allowed(&c, t + 1000 / RESPONDER_START_RATE + 1));
	CHECK(!unit_log_has("too many inbound handshakes"));
	/* the session hook spends the same budget: one token of a full one */
	memset(&c, 0, sizeof(c));
	CHECK(on_tls_start(NULL, &c));
	CHECK(c.responder_starts.credit ==
	      (int64_t)(RESPONDER_START_BURST - 1) * 1000);
}

static void test_inbound_key(void)
{
	char gk[96], bk[96];
	uint8_t pkt[1024];
	size_t len;
	struct tls_wrap_key ini, resp;

	peer_key_mesh(gk, bk, sizeof(gk));
	/* each peer's own key picks that peer, the global one d */
	len = reset_under(&C.peer_keys[0].initiator_key, pkt, sizeof(pkt));
	CHECK(inbound_key(&C, pkt, len, -1) == 0);
	len = reset_under(&C.peer_keys[1].initiator_key, pkt, sizeof(pkt));
	CHECK(inbound_key(&C, pkt, len, -1) == 1);
	len = reset_under(&G.initiator_key, pkt, sizeof(pkt));
	CHECK(inbound_key(&C, pkt, len, -1) == 2);
	/* a key no <peer> holds opens nothing, nor does a damaged packet */
	CHECK(tls_wrap_key_load_both_mem(tc_key_seeded(7), &ini, &resp) == 0);
	len = reset_under(&ini, pkt, sizeof(pkt));
	CHECK(inbound_key(&C, pkt, len, -1) == -1);
	len = reset_under(&C.peer_keys[0].initiator_key, pkt, sizeof(pkt));
	pkt[len - 1] ^= 1;
	CHECK(inbound_key(&C, pkt, len, -1) == -1);
	/* a reset is small: one over the cap is not tried, however sound */
	len = reset_sized(&C.peer_keys[0].initiator_key, pkt, sizeof(pkt),
			  MAX_RESET_SIZE - TLS_CRYPT_OVERHEAD);
	CHECK(len == MAX_RESET_SIZE);
	CHECK(inbound_key(&C, pkt, len, -1) == 0);
	len = reset_sized(&C.peer_keys[0].initiator_key, pkt, sizeof(pkt),
			  MAX_RESET_SIZE - TLS_CRYPT_OVERHEAD + 1);
	CHECK(inbound_key(&C, pkt, len, -1) == -1);
	/* the responder view does not open what a responder sent */
	len = reset_under(&C.peer_keys[0].responder_key, pkt, sizeof(pkt));
	CHECK(inbound_key(&C, pkt, len, -1) == -1);
	/* nothing to open with once the <peer>s are gone */
	A.peer_count = 0;
	len = reset_under(&C.peer_keys[0].initiator_key, pkt, sizeof(pkt));
	CHECK(inbound_key(&C, pkt, len, -1) == -1);
	unlink(gk);
	unlink(bk);
}

static void set_v4(struct sockaddr_storage *ss, socklen_t *len,
		   const char *ip, int port)
{
	struct sockaddr_in *v4 = (struct sockaddr_in *)ss;

	memset(ss, 0, sizeof(*ss));
	v4->sin_family = AF_INET;
	v4->sin_port = htons(port);
	inet_pton(AF_INET, ip, &v4->sin_addr);
	*len = sizeof(*v4);
}

static void test_hinted_peer(void)
{
	char gk[96], bk[96];
	struct sockaddr_storage src;
	socklen_t srclen;
	uint8_t pkt[256];
	size_t len;

	peer_key_mesh(gk, bk, sizeof(gk));
	/* a link dials c at 192.0.2.8:1194 */
	C.remotes[3].used = true;
	C.remotes[3].has_peer = true;
	C.remotes[3].peer.name = "c";
	set_v4(&C.remotes[3].dial_addr, &C.remotes[3].dial_addrlen,
	       "192.0.2.8", 1194);
	set_v4(&src, &srclen, "192.0.2.8", 1194);
	CHECK(hinted_peer(&C, (struct sockaddr *)&src, srclen) == 1);
	/* another port, or another host, hints nothing */
	set_v4(&src, &srclen, "192.0.2.8", 1195);
	CHECK(hinted_peer(&C, (struct sockaddr *)&src, srclen) == -1);
	set_v4(&src, &srclen, "192.0.2.9", 1194);
	CHECK(hinted_peer(&C, (struct sockaddr *)&src, srclen) == -1);
	/* nor does a link to no <peer> */
	C.remotes[3].has_peer = false;
	set_v4(&src, &srclen, "192.0.2.8", 1194);
	CHECK(hinted_peer(&C, (struct sockaddr *)&src, srclen) == -1);
	/* e shares b's key: skipping it skips b's */
	len = reset_under(&C.peer_keys[0].initiator_key, pkt, sizeof(pkt));
	CHECK(inbound_key(&C, pkt, len, 3) == -1);
	CHECK(inbound_key(&C, pkt, len, -1) == 0);
	/* the hinted key, once tried, is not tried again: b still opens
	 * under its own, c's does not */
	len = reset_under(&C.peer_keys[0].initiator_key, pkt, sizeof(pkt));
	CHECK(inbound_key(&C, pkt, len, 1) == 0);
	len = reset_under(&C.peer_keys[1].initiator_key, pkt, sizeof(pkt));
	CHECK(inbound_key(&C, pkt, len, 1) == -1);
	/* skipping d skips the global key, shared by no other <peer> here */
	len = reset_under(&G.initiator_key, pkt, sizeof(pkt));
	CHECK(inbound_key(&C, pkt, len, 2) == -1);
	CHECK(key_opens(&C, 2, pkt, len));
	/* from c's address, c's key or any other */
	C.remotes[3].has_peer = true;
	set_v4(&src, &srclen, "192.0.2.8", 1194);
	len = reset_under(&C.peer_keys[1].initiator_key, pkt, sizeof(pkt));
	CHECK(reset_key(&C, pkt, len, (struct sockaddr *)&src, srclen, 1000000) == 1);
	len = reset_under(&C.peer_keys[0].initiator_key, pkt, sizeof(pkt));
	CHECK(reset_key(&C, pkt, len, (struct sockaddr *)&src, srclen, 1000000) == 0);
	memset(&C.remotes[3], 0, sizeof(C.remotes[3]));
	unlink(gk);
	unlink(bk);
}

static void test_key_tries_allowed(void)
{
	static struct app_ctx c;
	const int per_ms = KEY_TRY_RATE / 1000;
	int64_t t = 1000000;
	int n = 0;

	/* a single key is never rationed */
	for (int i = 0; i < 10 * KEY_TRY_BURST; i++)
		n += key_tries_allowed(&c, t, 0);
	CHECK(n == 10 * KEY_TRY_BURST);
	/* a full burst first, then a warning */
	n = 0;
	while (n < 10 * KEY_TRY_BURST && key_tries_allowed(&c, t, 1))
		n++;
	CHECK(n == KEY_TRY_BURST);
	CHECK(unit_log_has("too many resets to try"));
	/* then KEY_TRY_RATE a second; a cost the budget cannot meet
	 * spends nothing */
	CHECK(key_tries_allowed(&c, t + 1, per_ms));
	CHECK(!key_tries_allowed(&c, t + 1, 1));
	CHECK(!key_tries_allowed(&c, t + 2, KEY_TRY_BURST));
	CHECK(key_tries_allowed(&c, t + 2, per_ms));
	n = 0;
	while (n < 10 * KEY_TRY_BURST && key_tries_allowed(&c, t + 1002, 1))
		n++;
	CHECK(n == KEY_TRY_RATE);
	/* no new warning within a minute of the last, one after */
	unit_log_reset();
	CHECK(!key_tries_allowed(&c, t + 1002, 1));
	CHECK(!unit_log_has("too many resets to try"));
	CHECK(!key_tries_allowed(&c, t + 61000, KEY_TRY_BURST + 1));
	CHECK(unit_log_has("too many resets to try"));
	CHECK(key_tries_allowed(&c, t + 61000, KEY_TRY_BURST));
	/* a clock gone back starts from where it is, not in debt */
	CHECK(!key_tries_allowed(&c, t, 1));
	CHECK(key_tries_allowed(&c, t + 1, per_ms));
	/* the first minute after boot warns too */
	memset(&c, 0, sizeof(c));
	unit_log_reset();
	CHECK(!key_tries_allowed(&c, 5000, KEY_TRY_BURST + 1));
	CHECK(unit_log_has("too many resets to try"));
}

static void test_reset_key_budget(void)
{
	char gk[96], bk[96];
	struct sockaddr_storage src, other;
	socklen_t srclen, otherlen;
	uint8_t pkt[1024];
	size_t len;
	int64_t t = 1000000;

	/* three distinct keys (b's, c's, the global one): two extra tries */
	peer_key_mesh(gk, bk, sizeof(gk));
	C.remotes[3].used = true;
	C.remotes[3].has_peer = true;
	C.remotes[3].peer.name = "c";
	set_v4(&C.remotes[3].dial_addr, &C.remotes[3].dial_addrlen,
	       "192.0.2.8", 1194);
	set_v4(&src, &srclen, "192.0.2.8", 1194);
	set_v4(&other, &otherlen, "198.51.100.1", 1194);
	/* the budget spent */
	C.key_tries.at = t;
	C.key_tries.credit = 0;
	/* c, from where its link dials, still gets in */
	len = reset_under(&C.peer_keys[1].initiator_key, pkt, sizeof(pkt));
	CHECK(reset_key(&C, pkt, len, (struct sockaddr *)&src, srclen, t) == 1);
	/* b, from elsewhere, waits for the budget */
	len = reset_under(&C.peer_keys[0].initiator_key, pkt, sizeof(pkt));
	CHECK(reset_key(&C, pkt, len, (struct sockaddr *)&other, otherlen,
			t) == -1);
	CHECK(reset_key(&C, pkt, len, (struct sockaddr *)&other, otherlen,
			t + 1) == 0);
	CHECK(C.key_tries.credit == KEY_TRY_RATE - 2000);
	/* an oversized reset spends nothing */
	len = reset_sized(&C.peer_keys[0].initiator_key, pkt, sizeof(pkt),
			  MAX_RESET_SIZE - TLS_CRYPT_OVERHEAD + 1);
	CHECK(reset_key(&C, pkt, len, (struct sockaddr *)&other, otherlen,
			t + 1) == -1);
	CHECK(C.key_tries.credit == KEY_TRY_RATE - 2000);
	memset(&C.remotes[3], 0, sizeof(C.remotes[3]));
	unlink(gk);
	unlink(bk);
}

/* tls-crypt output is fixed for a key, a packet id and a payload: bytes
 * pinned from the one-shot primitives, which a reused context must match,
 * key after key */
static void test_tls_crypt_kat(void)
{
	static const char want[] = "00070e151c232a3138000000015f0000008fdb98bac014544b6d6d1ff92903bc23f8e553fde829b42b77d00fc18c9d35acc56300f981cdcb2f1646f620bbb671717702a6ce973800099e87365805c5e19fdb6f9309d0b45b6d";
	struct tls_wrap_key ini[2], resp[2];
	uint8_t plain[1 + SESSION_ID_SIZE + 40], pkt[128], back[128];
	char hex[2 * sizeof(pkt) + 1];
	size_t blen;

	for (size_t i = 0; i < sizeof(plain); i++)
		plain[i] = (uint8_t)(i * 7);
	CHECK(tls_wrap_key_load_both_mem(tc_key_seeded(3), &ini[0],
					 &resp[0]) == 0);
	CHECK(tls_wrap_key_load_both_mem(tc_key_seeded(4), &ini[1],
					 &resp[1]) == 0);
	for (int round = 0; round < 4; round++) {
		struct tls_crypt_pid pid = { .time = 0x5f000000 };
		int k = round & 1;

		if (round == 2)
			tls_wrap_release(); /* set up again on next use */

		int len = tls_crypt_wrap(&ini[k], &pid, plain, sizeof(plain),
					 pkt, sizeof(pkt));
		CHECK(len == (int)sizeof(plain) + TLS_CRYPT_OVERHEAD - 9);
		CHECK(tls_crypt_unwrap(&resp[k], pkt, len, back, &blen) == 0);
		CHECK(blen == sizeof(plain) - 9 &&
		      !memcmp(back, plain + 9, blen));
		CHECK(tls_crypt_unwrap(&resp[!k], pkt, len, back, &blen) != 0);
		if (k)
			continue;
		for (int i = 0; i < len; i++)
			snprintf(hex + 2 * i, 3, "%02x", pkt[i]);
		if (strcmp(hex, want)) {
			fprintf(stderr, "  kat: %s\n", hex);
			CHECK(!strcmp(hex, want));
		}
	}
}

static void test_peer_key_current(void)
{
	char gk[96], bk[96];
	struct session *s = calloc(1, sizeof(*s));

	if (!s)
		exit(2);
	peer_key_mesh(gk, bk, sizeof(gk));
	/* before it authenticates: any <peer>'s key */
	s->cfg.wrap_key_responder = C.peer_keys[0].responder_key;
	CHECK(peer_key_current(&A, C.peer_keys, s));
	s->cfg.wrap_key_responder = G.responder_key;
	CHECK(peer_key_current(&A, C.peer_keys, s));
	memset(&s->cfg.wrap_key_responder, 0x5a,
	       sizeof(s->cfg.wrap_key_responder));
	CHECK(!peer_key_current(&A, C.peer_keys, s));

	/* once it has: its own <peer>'s only */
	snprintf(s->matched_peer_name, sizeof(s->matched_peer_name), "b");
	s->cfg.wrap_key_responder = C.peer_keys[0].responder_key;
	CHECK(peer_key_current(&A, C.peer_keys, s));
	/* b holds its own key: the global one admits only d */
	s->cfg.wrap_key_responder = G.responder_key;
	CHECK(!peer_key_current(&A, C.peer_keys, s));
	snprintf(s->matched_peer_name, sizeof(s->matched_peer_name), "d");
	CHECK(peer_key_current(&A, C.peer_keys, s));
	/* nor does another peer's own key */
	s->cfg.wrap_key_responder = C.peer_keys[1].responder_key;
	CHECK(!peer_key_current(&A, C.peer_keys, s));
	/* a <peer> no longer configured */
	snprintf(s->matched_peer_name, sizeof(s->matched_peer_name), "gone");
	CHECK(!peer_key_current(&A, C.peer_keys, s));
	free(s);
	unlink(gk);
	unlink(bk);
}

static void test_peer_link_key(void)
{
	char bk[96], bk2[96], conf[1024];
	struct tls_wrap_key ini, resp;
	bool keep[MAX_REMOTES];
	struct reload_plan p;
	int b;

	snprintf(bk, sizeof(bk), "%s", unit_write_file(tc_key_seeded(50)));
	snprintf(bk2, sizeof(bk2), "%s", unit_write_file(tc_key_seeded(51)));
	snprintf(conf, sizeof(conf),
		 TC RAWKEY "<peer>\nname b\npubkey PB\nremote 192.0.2.7\n"
			   "tls-crypt %s\n</peer>\n"
			   "<peer>\nname c\npubkey PC\nremote 192.0.2.8\n"
			   "</peer>\n",
		 bk);
	start(conf);
	b = find_link("b");
	/* a dialed <peer> wraps with its own key, the other the global */
	CHECK(tls_wrap_key_load_both_auto(bk, &ini, &resp) == 0);
	CHECK(wrap_key_eq(&C.remotes[b].initiator_key, &ini));
	CHECK(wrap_key_eq(&C.remotes[b].responder_key, &resp));
	CHECK(wrap_key_eq(&C.remotes[find_link("c")].initiator_key,
			  &G.initiator_key));

	/* a new key for b replaces its link alone */
	snprintf(conf, sizeof(conf),
		 TC RAWKEY "<peer>\nname b\npubkey PB\nremote 192.0.2.7\n"
			   "tls-crypt %s\n</peer>\n"
			   "<peer>\nname c\npubkey PC\nremote 192.0.2.8\n"
			   "</peer>\n",
		 bk2);
	replan(&p, keep, conf);
	CHECK(!keep[b] && keep[find_link("c")]);
	CHECK(p.add[0] && !p.add[1]);
	plan_wipe(&p);
	unlink(bk);
	unlink(bk2);
}

static void test_links_wipe(void)
{
	start(MIXED);

	int o = find_link("office");

	CHECK(!strcmp(C.remotes[o].auth_user, "u"));
	links_wipe(&C);
	CHECK(!C.remotes[o].auth_user[0] && !C.remotes[o].auth_pass[0]);
	/* the links themselves stay */
	CHECK(C.remotes[o].used && !strcmp(C.remotes[o].label, "office"));
}

/* Answers read from the crtext self-pipe come apart at their NULs,
 * however the reads fall */
static void test_crresp_records(void)
{
	static struct crresp q;
	char longest[CRRESP_MAX];
	int done = 0;

	/* two answers in one read: each is completed, in turn */
	CHECK(!crresp_byte(&q, 'a'));
	CHECK(crresp_byte(&q, '\0') && !strcmp(q.text, "a"));
	q.len = 0;
	CHECK(!crresp_byte(&q, 'b') && !crresp_byte(&q, 'c'));
	CHECK(crresp_byte(&q, '\0') && !strcmp(q.text, "bc"));
	q.len = 0;

	/* the longest one fits with its NUL, which is not left for later
	 * to be taken as an empty answer */
	memset(longest, 'x', sizeof(longest) - 1);
	longest[sizeof(longest) - 1] = '\0';
	for (size_t i = 0; i < sizeof(longest); i++)
		done += crresp_byte(&q, longest[i]);
	CHECK(done == 1 && q.len == CRRESP_MAX);
	CHECK(strlen(q.text) == CRRESP_MAX - 1);
	q.len = 0;

	/* a longer one, which nothing writes, is dropped whole: the next
	 * starts clean */
	done = 0;
	for (size_t i = 0; i < CRRESP_MAX; i++)
		done += crresp_byte(&q, 'y');
	/* wiped as soon as it is known to be too long */
	CHECK(!q.text[0] && !q.text[CRRESP_MAX - 1]);
	for (size_t i = 0; i < 5; i++)
		done += crresp_byte(&q, 'y');
	CHECK(!q.text[0]);
	done += crresp_byte(&q, '\0');
	CHECK(done == 0 && q.len == 0);
	CHECK(!crresp_byte(&q, 'z'));
	CHECK(crresp_byte(&q, '\0') && !strcmp(q.text, "z"));

	/* a read that ends inside an answer keeps its start for the next,
	 * and a delivered answer is wiped (no session waits for one here) */
	memset(&C, 0, sizeof(C));
	crresp_take(&C, "a\0bc", 4);
	CHECK(C.crresp.len == 2 && !memcmp(C.crresp.text, "bc", 2));
	crresp_take(&C, "\0", 1);
	CHECK(C.crresp.len == 0 && C.crresp.text[0] == '\0');
}

/* A tls-crypt-v2 mesh around us: our server key and b's, b's and c's
 * identities (a raw key, c's FP_A) and the keys they and others send */
static struct {
	char srv[1024], b_srv[1024];
	uint8_t id_b[32], id_c[32], id_x[32], id_d[32];
	char pin_b[RAWKEY_B64_LEN + 1], pin_d[RAWKEY_B64_LEN + 1];
	/* to b and c, made by b's server; from b, c, x and d, by ours */
	char to_b[2048], to_c[2048];
	struct tls_wrap_key from_b, from_c, from_x, from_d;
} V2;

static const char *v2_gen_id;

/* unit_write_file(), its path kept apart from the next one's */
static const char *v2_file(const char *text)
{
	static char paths[8][96];
	static int next;
	char *p = paths[next++ % 8];

	snprintf(p, sizeof(paths[0]), "%s", unit_write_file(text));
	return p;
}

static int v2_gen_client(void)
{
	return tls_crypt_v2_genkey_client_main(v2_gen_id);
}

/* A client key for @id, made by server key @srv, as PEM text (static) */
static const char *v2_client(const char *srv, const uint8_t id[32])
{
	static char b64[RAWKEY_B64_LEN + 1];
	const char *out;
	int ret;

	rawkey_encode(id, b64);
	v2_gen_id = b64;
	unit_set_stdin(srv);
	out = unit_capture_stdout(v2_gen_client, &ret);
	if (ret)
		exit(2);
	return out;
}

static void v2_from(const uint8_t id[32], struct tls_wrap_key *k)
{
	memset(k, 0, sizeof(*k));
	if (tls_wrap_key_load_v2(v2_client(V2.srv, id), k) < 0)
		exit(2);
}

static void v2_mesh_init(void)
{
	static const uint8_t us[32] = { 1 };
	const char *out;
	int ret;

	out = unit_capture_stdout(tls_crypt_v2_genkey_server_main, &ret);
	snprintf(V2.srv, sizeof(V2.srv), "%s", out);
	out = unit_capture_stdout(tls_crypt_v2_genkey_server_main, &ret);
	snprintf(V2.b_srv, sizeof(V2.b_srv), "%s", out);
	if (RAND_bytes(V2.id_b, 32) != 1 || RAND_bytes(V2.id_x, 32) != 1 ||
	    RAND_bytes(V2.id_d, 32) != 1)
		exit(2);
	for (int i = 0; i < 32; i++)
		sscanf(&FP_A[3 * i], "%2hhx", &V2.id_c[i]);
	rawkey_encode(V2.id_b, V2.pin_b);
	rawkey_encode(V2.id_d, V2.pin_d);
	snprintf(V2.to_b, sizeof(V2.to_b), "%s", v2_client(V2.b_srv, us));
	snprintf(V2.to_c, sizeof(V2.to_c), "%s", v2_client(V2.b_srv, us));
	v2_from(V2.id_b, &V2.from_b);
	v2_from(V2.id_c, &V2.from_c);
	v2_from(V2.id_x, &V2.from_x);
	v2_from(V2.id_d, &V2.from_d);
}

/* Our config: <peer>s b (raw key) and c (fingerprint) under tls-crypt-v2,
 * d under its own tls-crypt key, e under the global one; @with_b false
 * leaves b out.  Loaded for real into G and C. */
static void v2_mesh_load(bool with_b)
{
	static char conf[16384];
	size_t n = 0;

	n += snprintf(conf + n, sizeof(conf) - n,
		      "tls-crypt %s\n" RAWKEY "tls-crypt-v2-server %s\n",
		      v2_file(tc_key_seeded(0)),
		      v2_file(V2.srv));
	if (with_b)
		n += snprintf(conf + n, sizeof(conf) - n,
			      "<peer>\nname b\npubkey %s\ntls-crypt-v2 %s\n"
			      "</peer>\n",
			      V2.pin_b, v2_file(V2.to_b));
	snprintf(conf + n, sizeof(conf) - n,
		 "<peer>\nname c\npeer-fingerprint " FP_A "\n"
		 "<tls-crypt-v2>\n%s</tls-crypt-v2>\n</peer>\n"
		 "<peer>\nname d\npubkey %s\ntls-crypt %s\n</peer>\n"
		 "<peer>\nname e\npubkey PE\n</peer>\n",
		 V2.to_c, V2.pin_d, v2_file(tc_key_seeded(50)));
	memset(&C, 0, sizeof(C));
	if (parse_into(&A, conf) < 0 || link_globals_load(&G, &A) < 0) {
		fprintf(stderr, "  bad v2 config:\n%s%s", conf, unit_log);
		exit(2);
	}
	C.args = &A;
	memcpy(C.peer_keys, G.peer_keys, sizeof(C.peer_keys));
	C.have_v2_server = G.have_v2_server;
	C.v2_server = G.v2_server;
}

/* A HARD_RESET_CLIENT_V3 under @k, its WKc appended, with @extra bytes
 * of payload; @op another opcode */
static size_t v2_reset_op(const struct tls_wrap_key *k, uint8_t op,
			  size_t extra, uint8_t *out, size_t cap)
{
	struct tls_crypt_pid pid = { 0 };
	const uint8_t plain[1 + SESSION_ID_SIZE + 512] = { op << 3, 1, 2, 3,
							    4, 5, 6, 7, 8 };
	int len = tls_crypt_wrap(k, &pid, plain, 1 + SESSION_ID_SIZE + extra,
				 out, cap - k->wkc_len);

	CHECK(len > 0);
	if (len <= 0)
		return 0;
	memcpy(out + len, k->wkc, k->wkc_len);
	return (size_t)len + k->wkc_len;
}

static size_t v2_reset(const struct tls_wrap_key *k, uint8_t *out, size_t cap)
{
	return v2_reset_op(k, P_CONTROL_HARD_RESET_CLIENT_V3, 12, out, cap);
}

/* A client key of stock's format whose WKc carries @meta bytes of
 * metadata (unwrapped by nobody here), as PEM text (static) */
static const char *v2_client_meta(size_t meta)
{
	static char out[2048];
	uint8_t raw[256 + 32 + 256 + 64 + 2] = { 0 };
	char b64[4 * (sizeof(raw) + 2) / 3 + 1];
	size_t wkc = 32 + 256 + meta + 2, n = 0;
	int len;

	raw[256 + wkc - 2] = (uint8_t)(wkc >> 8);
	raw[256 + wkc - 1] = (uint8_t)wkc;
	len = EVP_EncodeBlock((unsigned char *)b64, raw, (int)(256 + wkc));
	n += snprintf(out, sizeof(out),
		      "-----BEGIN OpenVPN tls-crypt-v2 client key-----\n");
	for (int i = 0; i < len; i += 64)
		n += snprintf(out + n, sizeof(out) - n, "%.*s\n",
			      len - i < 64 ? len - i : 64, b64 + i);
	snprintf(out + n, sizeof(out) - n,
		 "-----END OpenVPN tls-crypt-v2 client key-----\n");
	return out;
}

static void test_v2_peer_keys_load(void)
{
	char conf[4096];
	const struct peer_key *pk = G.peer_keys;

	v2_mesh_load(true);
	CHECK(G.have_v2_server && C.have_v2_server);
	/* b and c: their own v2 key, sending only, named by their pin */
	CHECK(pk[0].v2 && pk[1].v2 && !pk[2].v2 && !pk[3].v2);
	CHECK(!memcmp(pk[0].id, V2.id_b, 32) && !memcmp(pk[1].id, V2.id_c, 32));
	CHECK(pk[0].initiator_key.no_rx && pk[1].responder_key.no_rx);
	CHECK(!memcmp(&pk[0].initiator_key, &pk[0].responder_key,
		      sizeof(pk[0].initiator_key)));
	CHECK(pk[0].initiator_key.wkc_len == 323);
	CHECK(!pk[2].initiator_key.no_rx && !pk[3].responder_key.no_rx);
	CHECK(pk[0].first == 0 && pk[1].first == 1);

	/* an unreadable server key, or <peer> key, fails the config */
	snprintf(conf, sizeof(conf),
		 RAWKEY "tls-crypt-v2-server /nonexistent/s.key\n"
			"<peer>\nname b\npubkey %s\ntls-crypt-v2 %s\n</peer>\n",
		 V2.pin_b, v2_file(V2.to_b));
	CHECK(parse_into(&A, conf) == 0);
	unit_log_reset();
	CHECK(link_globals_load(&G, &A) < 0);
	CHECK_LOG("failed to load tls-crypt-v2-server key");
	snprintf(conf, sizeof(conf),
		 RAWKEY "tls-crypt-v2-server %s\n<peer>\nname b\npubkey %s\n"
			"tls-crypt-v2 /nonexistent/b.key\n</peer>\n",
		 v2_file(V2.srv), V2.pin_b);
	CHECK(parse_into(&A, conf) == 0);
	unit_log_reset();
	CHECK(link_globals_load(&G, &A) < 0);
	CHECK_LOG("<peer> b: failed to load tls-crypt-v2 key");
	/* a key whose WKc is not an identity's alone, as stock's with a
	 * timestamp: the peer would take none of its resets */
	CHECK(tls_wrap_key_load_v2(v2_client_meta(9), &G.peer_keys[0]
						       .initiator_key) == 0);
	for (size_t meta = 9; meta <= 34; meta += 25) {
		snprintf(conf, sizeof(conf),
			 RAWKEY "tls-crypt-v2-server %s\n<peer>\nname b\n"
				"pubkey %s\ntls-crypt-v2 %s\n</peer>\n",
			 v2_file(V2.srv), V2.pin_b,
			 v2_file(v2_client_meta(meta)));
		CHECK(parse_into(&A, conf) == 0);
		unit_log_reset();
		CHECK(link_globals_load(&G, &A) < 0);
		CHECK_LOG("must be made for an identity");
		CHECK_LOG("<peer> b: failed to load tls-crypt-v2 key");
	}
	CHECK(peer_v2_load(v2_client_meta(33), &G.peer_keys[0]
						   .initiator_key) == 0);
	/* a pin that is no identity */
	snprintf(conf, sizeof(conf),
		 RAWKEY "tls-crypt-v2-server %s\n<peer>\nname b\npubkey PB\n"
			"tls-crypt-v2 %s\n</peer>\n",
		 v2_file(V2.srv), v2_file(V2.to_b));
	CHECK(parse_into(&A, conf) == 0);
	unit_log_reset();
	CHECK(link_globals_load(&G, &A) < 0);
	CHECK_LOG("<peer> b: failed to load tls-crypt-v2 key");
}

/* An inbound V3 reset picks its <peer> by the identity its WKc names */
static void test_v2_reset_peer(void)
{
	uint8_t pkt[2048];
	size_t len;

	v2_mesh_load(true);
	len = v2_reset(&V2.from_b, pkt, sizeof(pkt));
	CHECK(v2_reset_peer(&C, pkt, len) == 0);
	CHECK(inbound_peer(&C, pkt, len) == 0);
	len = v2_reset(&V2.from_c, pkt, sizeof(pkt));
	CHECK(v2_reset_peer(&C, pkt, len) == 1);
	CHECK(inbound_peer(&C, pkt, len) == 1);

	/* an identity no <peer> pins, or one under tls-crypt: logged once a
	 * minute */
	unit_log_reset();
	len = v2_reset(&V2.from_x, pkt, sizeof(pkt));
	CHECK(v2_reset_peer(&C, pkt, len) == -1);
	CHECK_LOG("names no tls-crypt-v2 <peer>");
	unit_log_reset();
	CHECK(inbound_peer(&C, pkt, len) == -1);
	len = v2_reset(&V2.from_d, pkt, sizeof(pkt));
	CHECK(v2_reset_peer(&C, pkt, len) == -1);
	CHECK(!unit_log_has("names no"));
	C.v2_strangers.warn_at -= 60000;
	CHECK(v2_reset_peer(&C, pkt, len) == -1);
	CHECK_LOG("names no tls-crypt-v2 <peer>");

	/* neither does a WKc that opens on a reset that does not */
	unit_log_reset();
	len = v2_reset(&V2.from_x, pkt, sizeof(pkt));
	pkt[20] ^= 1;
	C.v2_strangers.warn_at -= 60000;
	CHECK(v2_reset_peer(&C, pkt, len) == -1);
	CHECK(!unit_log_has("names no"));

	/* b's WKc on a reset under another key; b's damaged */
	len = v2_reset(&V2.from_c, pkt, sizeof(pkt));
	memcpy(pkt + len - V2.from_c.wkc_len, V2.from_b.wkc, V2.from_b.wkc_len);
	CHECK(v2_reset_peer(&C, pkt, len) == -1);
	len = v2_reset(&V2.from_b, pkt, sizeof(pkt));
	pkt[20] ^= 1;
	CHECK(v2_reset_peer(&C, pkt, len) == -1);
	pkt[20] ^= 1;
	pkt[len - 100] ^= 1;
	CHECK(v2_reset_peer(&C, pkt, len) == -1);
	/* one over the reset cap, however sound */
	len = v2_reset_op(&V2.from_b, P_CONTROL_HARD_RESET_CLIENT_V3,
			  MAX_RESET_SIZE - TLS_CRYPT_OVERHEAD, pkt, sizeof(pkt));
	CHECK(v2_reset_peer(&C, pkt, len) == 0);
	len = v2_reset_op(&V2.from_b, P_CONTROL_HARD_RESET_CLIENT_V3,
			  MAX_RESET_SIZE - TLS_CRYPT_OVERHEAD + 1, pkt,
			  sizeof(pkt));
	CHECK(v2_reset_peer(&C, pkt, len) == -1);

	/* an accepted connection's V2 reset is tried under the tls-crypt
	 * keys, and b's key is none of them */
	len = reset_under(&C.peer_keys[2].initiator_key, pkt, sizeof(pkt));
	CHECK(inbound_peer(&C, pkt, len) == 2);
	len = v2_reset_op(&V2.from_b, P_CONTROL_HARD_RESET_CLIENT_V2, 12, pkt,
			  sizeof(pkt));
	CHECK(inbound_peer(&C, pkt, len) == -1);
	len = reset_under(&V2.from_b, pkt, sizeof(pkt));
	CHECK(inbound_peer(&C, pkt, len) == -1);
	CHECK(inbound_peer(&C, pkt, 0) == -1);

	/* without our server key, nothing */
	len = v2_reset(&V2.from_b, pkt, sizeof(pkt));
	C.have_v2_server = false;
	CHECK(v2_reset_peer(&C, pkt, len) == -1);

	/* b gone (a reload): its reset picks nobody, c's still c */
	v2_mesh_load(false);
	CHECK(v2_reset_peer(&C, pkt, len) == -1);
	len = v2_reset(&V2.from_c, pkt, sizeof(pkt));
	CHECK(v2_reset_peer(&C, pkt, len) == 0);
	CHECK(!strcmp(A.peers[0].name, "c"));
}

/* A v2 session's key is current by the half it sends under: it receives
 * under its peer's own, learned */
static void test_v2_peer_key_current(void)
{
	struct session *s = calloc(1, sizeof(*s));

	if (!s)
		exit(2);
	v2_mesh_load(true);
	s->cfg.wrap_key_responder = C.peer_keys[0].responder_key;
	memcpy(s->cfg.wrap_key_responder.ka_dec, V2.from_b.ka_enc, 32);
	memcpy(s->cfg.wrap_key_responder.ke_dec, V2.from_b.ke_enc, 32);
	s->cfg.wrap_key_responder.no_rx = false;
	CHECK(peer_key_current(&A, C.peer_keys, s));
	snprintf(s->matched_peer_name, sizeof(s->matched_peer_name), "b");
	CHECK(peer_key_current(&A, C.peer_keys, s));
	/* b's key under c's name; c's, or another sending half, under b's */
	snprintf(s->matched_peer_name, sizeof(s->matched_peer_name), "c");
	CHECK(!peer_key_current(&A, C.peer_keys, s));
	snprintf(s->matched_peer_name, sizeof(s->matched_peer_name), "b");
	s->cfg.wrap_key_responder = C.peer_keys[1].responder_key;
	CHECK(!peer_key_current(&A, C.peer_keys, s));
	s->cfg.wrap_key_responder = C.peer_keys[0].responder_key;
	s->cfg.wrap_key_responder.ka_enc[0] ^= 1;
	CHECK(!peer_key_current(&A, C.peer_keys, s));
	/* a tls-crypt <peer> still compares both halves */
	snprintf(s->matched_peer_name, sizeof(s->matched_peer_name), "d");
	s->cfg.wrap_key_responder = C.peer_keys[2].responder_key;
	CHECK(peer_key_current(&A, C.peer_keys, s));
	s->cfg.wrap_key_responder.ka_dec[0] ^= 1;
	CHECK(!peer_key_current(&A, C.peer_keys, s));
	/* b, removed by a reload */
	v2_mesh_load(false);
	snprintf(s->matched_peer_name, sizeof(s->matched_peer_name), "b");
	s->cfg.wrap_key_responder = G.peer_keys[0].responder_key;
	CHECK(!peer_key_current(&A, C.peer_keys, s));
	free(s);
}

/* A dialed <peer>'s link sends under its v2 key in both roles; a
 * <pull>'s v2 key is stock's, both halves known */
static void test_v2_link_keys(void)
{
	char conf[8192];
	const struct remote_slot *b, *p;

	snprintf(conf, sizeof(conf),
		 TC RAWKEY X509_ID "ca ca.crt\ntls-crypt-v2-server %s\n"
			   "<peer>\nname b\npubkey %s\nremote 192.0.2.7\n"
			   "tls-crypt-v2 %s\n</peer>\n"
			   "<pull>\nname p\nremote 192.0.2.9\n"
			   "tls-crypt-v2 %s\n</pull>\n",
		 v2_file(V2.srv), V2.pin_b, v2_file(V2.to_b),
		 v2_file(V2.to_c));
	start(conf);
	b = &C.remotes[find_link("b")];
	p = &C.remotes[find_link("p")];
	CHECK(b->initiator_key.no_rx && b->initiator_key.wkc_len == 323);
	CHECK(!memcmp(&b->initiator_key, &b->responder_key,
		      sizeof(b->initiator_key)));
	CHECK(!p->initiator_key.no_rx && p->initiator_key.wkc_len == 323);
	CHECK(b->v2 && !p->v2);
	links_wipe(&C);
}

int main(void)
{
	unit_init();
	RUN(test_remote_label);
	RUN(test_remote_via);
	RUN(test_resolve_alt);
	RUN(test_peer_link);
	RUN(test_setup_links);
	RUN(test_pull_auth_not_inherited);
	RUN(test_setup_remote_requirements);
	RUN(test_remote_retry);
	RUN(test_reconnect_pushed_end);
	RUN(test_remote_random);
	RUN(test_peer_status_resolving);
	RUN(test_link_same);
	RUN(test_session_trust_server);
	RUN(test_session_trust_peer_link);
	RUN(test_session_trust_responder);
	RUN(test_session_trust_x509_mesh);
	RUN(test_session_trust_keys_and_addresses);
	RUN(test_session_trust_bare_server);
	RUN(test_session_trust_rawkey_without_peers);
	RUN(test_inbound_enabled);
	RUN(test_peer_present);
	RUN(test_same_identity);
	RUN(test_owned_elsewhere);
	RUN(test_reload_trust_pins);
	RUN(test_link_adopts);
	RUN(test_reload_plan_unchanged);
	RUN(test_reload_plan_changes);
	RUN(test_reload_plan_kinds);
	RUN(test_reload_plan_full_table);
	RUN(test_reload_plan_blocks);
	RUN(test_reload_plan_globals);
	RUN(test_reload_plan_rawkey_identity);
	RUN(test_plan_links_fails);
	RUN(test_reload_restart_option);
	RUN(test_reload_adopt_options);
	RUN(test_slot_inbound);
	RUN(test_keys_valid);
	RUN(test_keys_valid_own_pubkey);
	RUN(test_keys_valid_mixups);
	RUN(test_links_wipe);
	RUN(test_tun_addrs);
	RUN(test_keep_config);
	RUN(test_pull_remote_cert_tls_link);
	RUN(test_check_config);
	RUN(test_check_config_wire);
	RUN(test_wire_mtu);
	RUN(test_peer_keys_load);
	RUN(test_bucket);
	RUN(test_responder_start_rate);
	RUN(test_inbound_key);
	RUN(test_hinted_peer);
	RUN(test_key_tries_allowed);
	RUN(test_reset_key_budget);
	RUN(test_tls_crypt_kat);
	RUN(test_peer_key_current);
	RUN(test_peer_link_key);
	RUN(test_crresp_records);
	v2_mesh_init();
	RUN(test_v2_peer_keys_load);
	RUN(test_v2_reset_peer);
	RUN(test_v2_peer_key_current);
	RUN(test_v2_link_keys);
	return unit_done();
}

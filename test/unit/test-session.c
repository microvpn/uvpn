// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — unit tests of a session's <peer> trust: matching a presented
 * certificate by public key or fingerprint, and vetting the VPN IPs the
 * matched peer claims against its pins.  The session source is included so
 * its static helpers are reachable.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
/* session.c sends through test_socket_send(), defined below, so the test
 * does not depend on how libdco is linked */
#define ldco_socket_send test_socket_send
#include "src/session.c"

#include "unit.h"

/* A fresh ML-DSA-65 key */
static EVP_PKEY *new_key(void)
{
	uint8_t seed[RAWKEY_LEN];

	if (RAND_bytes(seed, sizeof(seed)) != 1)
		exit(2);
	return rawkey_from_seed(seed);
}

/* The pubkey value pinning @k, malloc'd */
static char *pin_of(EVP_PKEY *k)
{
	uint8_t h[RAWKEY_LEN];
	char *b64 = malloc(RAWKEY_B64_LEN + 1);

	if (!b64 || rawkey_pub_hash(k, h) < 0)
		exit(2);
	rawkey_encode(h, b64);
	return b64;
}

/* A self-signed certificate of @k, CN @cn */
static X509 *self_signed(EVP_PKEY *k, const char *cn)
{
	X509 *x = X509_new();
	X509_NAME *name = x ? X509_get_subject_name(x) : NULL;

	if (!name || !X509_set_version(x, 2) ||
	    !ASN1_INTEGER_set(X509_get_serialNumber(x), 1) ||
	    !X509_gmtime_adj(X509_getm_notBefore(x), 0) ||
	    !X509_gmtime_adj(X509_getm_notAfter(x), 3600) ||
	    !X509_set_pubkey(x, k) ||
	    !X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
					(const unsigned char *)cn, -1, -1, 0) ||
	    !X509_set_issuer_name(x, name) || !X509_sign(x, k, NULL))
		exit(2);
	return x;
}

/* A self-signed certificate of a fresh key (in @key, if not NULL) */
static X509 *new_cert(const char *cn, EVP_PKEY **key)
{
	EVP_PKEY *k = new_key();
	X509 *x = k ? self_signed(k, cn) : NULL;

	if (!x)
		exit(2);
	if (key)
		*key = k;
	else
		EVP_PKEY_free(k);
	return x;
}

static void fingerprint(X509 *x, uint8_t out[32])
{
	unsigned int n = 32;

	if (!X509_digest(x, EVP_sha256(), out, &n) || n != 32)
		exit(2);
}

static struct session *new_session(const struct peer_id *peers,
				   const int *count)
{
	struct session *s = calloc(1, sizeof(*s));

	if (!s)
		exit(2);
	snprintf(s->log_name, sizeof(s->log_name), "test");
	s->cfg.peers = peers;
	s->cfg.peer_count = count;
	/* the data ciphers, as session_init() sets them */
	s->ciphers[0] = LDCO_CIPHER_AES_GCM;
	s->ciphers[1] = LDCO_CIPHER_CHACHA20_POLY1305;
	s->cipher_count = 2;
	s->cipher = LDCO_CIPHER_AES_GCM;
	return s;
}

static void test_peer_entry_accept(void)
{
	EVP_PKEY *k;
	X509 *raw = new_cert("raw", &k);
	char *raw_pub = pin_of(k);
	/* certificate nodes, trusted by fingerprint (a), by the hash of
	 * their certificate's key (b: not a raw key, so never matched), or
	 * not at all (c) */
	X509 *ca = new_cert("a", NULL), *cb = new_cert("b", NULL),
	     *cc = new_cert("c", NULL);
	char *b_pub = pin_of(X509_get0_pubkey(cb));
	struct peer_id peers[3] = {
		{ .name = "raw", .pubkey_b64 = raw_pub },
		{ .name = "node-a", .has_fp = true },
		{ .name = "node-b", .pubkey_b64 = b_pub },
	};
	int count = 3;
	struct session *s;
	uint8_t fp_a[32];

	CHECK(k && raw_pub && raw && b_pub);
	fingerprint(ca, fp_a);
	memcpy(peers[1].fp, fp_a, 32);

	s = new_session(peers, &count);
	CHECK(peer_entry_accept(s, ca) == 1);
	CHECK(!strcmp(s->matched_peer_name, "node-a"));
	/* a fingerprint match records it, for revocation and rekeys */
	CHECK(s->matched_id_kind == SESSION_ID_CERT &&
	      !memcmp(s->matched_id, fp_a, 32));
	free(s);

	/* a pubkey pin matches only a raw key, not a certificate's key */
	s = new_session(peers, &count);
	CHECK(peer_entry_accept(s, raw) == 0);
	CHECK(peer_entry_accept(s, cb) == 0);
	CHECK(!s->matched_peer_name[0]);
	CHECK(s->matched_id_kind == SESSION_ID_NONE);
	free(s);

	/* unknown certificate */
	s = new_session(peers, &count);
	unit_log_reset();
	CHECK(peer_entry_accept(s, cc) == 0);
	CHECK(!s->matched_peer_name[0]);
	CHECK_LOG("test: peer matches no configured <peer>");
	CHECK(peer_entry_accept(s, NULL) == 0);
	free(s);

	/* the count is read live: a reload that shrinks the table hides
	 * the entries past it */
	s = new_session(peers, &count);
	count = 1;
	CHECK(peer_entry_accept(s, ca) == 0);
	/* cppcheck-suppress redundantAssignment ; @s reads it */
	count = 2;
	CHECK(peer_entry_accept(s, ca) == 1);
	free(s);

	/* no <peer> list at all */
	s = new_session(peers, NULL);
	CHECK(peer_entry_accept(s, ca) == 0);
	free(s);

	/* a certificate skips pubkey entries for the fingerprint one */
	struct peer_id twice[2] = {
		{ .name = "by-key", .pubkey_b64 = b_pub },
		{ .name = "by-fp", .has_fp = true },
	};
	int two = 2;

	fingerprint(cb, twice[1].fp);
	s = new_session(twice, &two);
	CHECK(peer_entry_accept(s, cb) == 1);
	CHECK(!strcmp(s->matched_peer_name, "by-fp") &&
	      s->matched_id_kind == SESSION_ID_CERT);
	free(s);

	X509_free(raw);
	X509_free(ca);
	X509_free(cb);
	X509_free(cc);
	EVP_PKEY_free(k);
	free(raw_pub);
	free(b_pub);
}

/* A fresh Ed25519 key, the algorithm of older uvpn raw keys */
static EVP_PKEY *new_ed25519(void)
{
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
	EVP_PKEY *k = NULL;

	if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 ||
	    EVP_PKEY_keygen(ctx, &k) <= 0)
		exit(2);
	EVP_PKEY_CTX_free(ctx);
	return k;
}

static void test_peer_entry_accept_rpk(void)
{
	EVP_PKEY *k = new_key(), *other = new_key(), *ed = new_ed25519();
	char *k_pub = pin_of(k), *ed_pub = pin_of(ed);
	const struct peer_id peers[3] = {
		{ .name = "by-fp", .has_fp = true },
		{ .name = "raw", .pubkey_b64 = k_pub },
		{ .name = "old", .pubkey_b64 = ed_pub },
	};
	int count = 3;
	struct session *s = new_session(peers, &count);
	uint8_t h[RAWKEY_LEN];

	CHECK(peer_entry_accept_rpk(s, k) == 1);
	CHECK(!strcmp(s->matched_peer_name, "raw"));
	/* the key's hash is recorded, as a raw key */
	CHECK(rawkey_pub_hash(k, h) == 0);
	CHECK(s->matched_id_kind == SESSION_ID_RAWKEY &&
	      !memcmp(s->matched_id, h, RAWKEY_LEN));
	free(s);

	s = new_session(peers, &count);
	unit_log_reset();
	CHECK(peer_entry_accept_rpk(s, other) == 0);
	CHECK(!s->matched_peer_name[0]);
	CHECK_LOG("test: peer matches no configured <peer>");
	free(s);

	/* pinned, but not ML-DSA-65 */
	s = new_session(peers, &count);
	unit_log_reset();
	CHECK(peer_entry_accept_rpk(s, ed) == 0);
	CHECK(!s->matched_peer_name[0]);
	CHECK_LOG("test: peer presented a raw key that is not ML-DSA-65");
	free(s);

	EVP_PKEY_free(k);
	EVP_PKEY_free(other);
	EVP_PKEY_free(ed);
	free(k_pub);
	free(ed_pub);
}

/* One end of an in-memory mesh handshake */
struct hs_end {
	struct session *sess;
	SSL_CTX *ctx;
	SSL *ssl;
};

/*
 * Set up @e as a mesh node trusting @peers: presenting @key as a raw key
 * when @cert is NULL, else @cert with @key.
 */
static void hs_end_init(struct hs_end *e, const char *name, EVP_PKEY *key,
			X509 *cert, const struct peer_id *peers,
			const int *count, bool initiator)
{
	e->sess = new_session(peers, count);
	snprintf(e->sess->log_name, sizeof(e->sess->log_name), "%s", name);
	e->sess->rawkey_mode = !cert;
	e->sess->cfg.is_initiator = initiator;
	e->ctx = SSL_CTX_new(TLS_method());
	if (!e->ctx || !SSL_CTX_set_min_proto_version(e->ctx, TLS1_3_VERSION) ||
	    (cert && SSL_CTX_use_certificate(e->ctx, cert) != 1) ||
	    SSL_CTX_use_PrivateKey(e->ctx, key) != 1)
		exit(2);
	if (g_ssl_ctx_idx < 0)
		g_ssl_ctx_idx = SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL,
							 NULL);
	SSL_CTX_set_ex_data(e->ctx, g_ssl_ctx_idx, e->sess);
	SSL_CTX_set_verify(e->ctx,
			   SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
			   verify_peer_entry_cb);
	e->ssl = SSL_new(e->ctx);
	if (!e->ssl)
		exit(2);
	if (initiator)
		SSL_set_connect_state(e->ssl);
	else
		SSL_set_accept_state(e->ssl);
	if (set_mesh_cert_types(e->ssl, !cert, initiator) < 0)
		exit(2);
}

static void hs_end_free(struct hs_end *e)
{
	SSL_free(e->ssl);
	SSL_CTX_free(e->ctx);
	free(e->sess);
}

/* Run the handshake between @a and @b over memory BIOs: 1 if both ends
 * complete it, else 0 */
static int hs_run(struct hs_end *a, struct hs_end *b)
{
	BIO *a_to_b = BIO_new(BIO_s_mem()), *b_to_a = BIO_new(BIO_s_mem());
	int done_a = 0, done_b = 0;

	BIO_up_ref(a_to_b);
	BIO_up_ref(b_to_a);
	SSL_set_bio(a->ssl, b_to_a, a_to_b);
	SSL_set_bio(b->ssl, a_to_b, b_to_a);
	for (int i = 0; i < 20 && !(done_a && done_b); i++) {
		int ra = done_a ? 1 : SSL_do_handshake(a->ssl);
		int rb = done_b ? 1 : SSL_do_handshake(b->ssl);

		done_a = ra == 1;
		done_b = rb == 1;
		if ((ra <= 0 && SSL_get_error(a->ssl, ra) == SSL_ERROR_SSL) ||
		    (rb <= 0 && SSL_get_error(b->ssl, rb) == SSL_ERROR_SSL))
			break;
	}
	ERR_clear_error();
	return done_a && done_b;
}

/* Did @e's peer sign its handshake with ML-DSA-65? */
static bool peer_signed_mldsa65(const struct hs_end *e)
{
	const char *name = NULL;

	return SSL_get0_peer_signature_name(e->ssl, &name) == 1 && name &&
	       !strcmp(name, "mldsa65");
}

static void test_rawkey_handshake(void)
{
	EVP_PKEY *ka = new_key(), *kb = new_key(), *kx = new_key();
	X509 *cx = self_signed(kx, "x509-node");
	char *pa = pin_of(ka), *pb = pin_of(kb), *px = pin_of(kx);
	struct peer_id a_peers[2] = {
		{ .name = "node-b", .pubkey_b64 = pb },
		{ .name = "node-x", .has_fp = true },
	};
	struct peer_id b_peers[1] = { { .name = "node-a", .pubkey_b64 = pa } };
	const struct peer_id x_peers[1] = {
		{ .name = "node-a", .pubkey_b64 = pa }
	};
	int two = 2, one = 1;
	struct hs_end a, b;

	fingerprint(cx, a_peers[1].fp);

	/* raw key both ways: RFC 7250 in both directions */
	hs_end_init(&a, "a", ka, NULL, a_peers, &two, false);
	hs_end_init(&b, "b", kb, NULL, b_peers, &one, true);
	CHECK(hs_run(&b, &a));
	CHECK(SSL_get_negotiated_client_cert_type(a.ssl) == TLSEXT_cert_type_rpk);
	CHECK(SSL_get_negotiated_server_cert_type(a.ssl) == TLSEXT_cert_type_rpk);
	CHECK(peer_signed_mldsa65(&a) && peer_signed_mldsa65(&b));
	CHECK(!strcmp(a.sess->matched_peer_name, "node-b"));
	CHECK(!strcmp(b.sess->matched_peer_name, "node-a"));
	hs_end_free(&a);
	hs_end_free(&b);

	/* the same with the roles swapped */
	hs_end_init(&a, "a", ka, NULL, a_peers, &two, true);
	hs_end_init(&b, "b", kb, NULL, b_peers, &one, false);
	CHECK(hs_run(&a, &b));
	CHECK(SSL_get_negotiated_client_cert_type(b.ssl) == TLSEXT_cert_type_rpk);
	CHECK(SSL_get_negotiated_server_cert_type(b.ssl) == TLSEXT_cert_type_rpk);
	hs_end_free(&a);
	hs_end_free(&b);

	/* a certificate node and a raw-key node, each in its own form */
	hs_end_init(&a, "a", ka, NULL, a_peers, &two, false);
	hs_end_init(&b, "x", kx, cx, x_peers, &one, true);
	CHECK(hs_run(&b, &a));
	CHECK(SSL_get_negotiated_client_cert_type(a.ssl) == TLSEXT_cert_type_x509);
	CHECK(SSL_get_negotiated_server_cert_type(a.ssl) == TLSEXT_cert_type_rpk);
	CHECK(!strcmp(a.sess->matched_peer_name, "node-x"));
	CHECK(!strcmp(b.sess->matched_peer_name, "node-a"));
	hs_end_free(&a);
	hs_end_free(&b);

	/* the same with the raw-key node initiating */
	hs_end_init(&a, "a", ka, NULL, a_peers, &two, true);
	hs_end_init(&b, "x", kx, cx, x_peers, &one, false);
	CHECK(hs_run(&a, &b));
	CHECK(SSL_get_negotiated_client_cert_type(b.ssl) == TLSEXT_cert_type_rpk);
	CHECK(SSL_get_negotiated_server_cert_type(b.ssl) == TLSEXT_cert_type_x509);
	CHECK(!strcmp(a.sess->matched_peer_name, "node-x"));
	CHECK(!strcmp(b.sess->matched_peer_name, "node-a"));
	hs_end_free(&a);
	hs_end_free(&b);

	/* an unpinned raw key is refused */
	b_peers[0].pubkey_b64 = px;
	hs_end_init(&a, "a", ka, NULL, a_peers, &two, false);
	hs_end_init(&b, "b", kb, NULL, b_peers, &one, true);
	unit_log_reset();
	CHECK(!hs_run(&b, &a));
	CHECK_LOG("b: peer matches no configured <peer>");
	hs_end_free(&a);
	hs_end_free(&b);

	X509_free(cx);
	EVP_PKEY_free(ka);
	EVP_PKEY_free(kb);
	EVP_PKEY_free(kx);
	free(pa);
	free(pb);
	free(px);
}

/* Has @to, up and running, taken an exit from what @from wrote it? */
static bool exit_seen(struct hs_end *to)
{
	to->sess->ssl = to->ssl;
	to->sess->state = SESS_ACTIVE;
	handle_active_messages(to->sess);
	return to->sess->state == SESS_ERROR;
}

/* A peer's exit is seen behind whatever else it said first */
static void test_exit_after_messages(void)
{
	EVP_PKEY *ka = new_key(), *kb = new_key();
	char *pa = pin_of(ka), *pb = pin_of(kb);
	const struct peer_id a_peers[1] = {
		{ .name = "node-b", .pubkey_b64 = pb }
	};
	const struct peer_id b_peers[1] = {
		{ .name = "node-a", .pubkey_b64 = pa }
	};
	int one = 1;
	struct hs_end a, b;
	char big[3000];

	hs_end_init(&a, "a", ka, NULL, a_peers, &one, true);
	hs_end_init(&b, "b", kb, NULL, b_peers, &one, false);
	CHECK(hs_run(&a, &b));

	/* nothing said, and something that is not an exit */
	CHECK(!exit_seen(&b));
	CHECK(SSL_write(a.ssl, "INFO,hello", 11) == 11);
	CHECK(!exit_seen(&b));

	/* a message longer than one read, with "EXIT" where a read
	 * starts: still one message, and not an exit */
	memset(big, 'E', sizeof(big));
	memcpy(big + 1023, "EXIT", 4);
	big[sizeof(big) - 1] = '\0';
	CHECK(SSL_write(a.ssl, big, sizeof(big)) == sizeof(big));
	CHECK(!exit_seen(&b));

	/* the exit behind a long message, both waiting to be read */
	memset(big, 'x', sizeof(big) - 1);
	CHECK(SSL_write(a.ssl, big, sizeof(big)) == sizeof(big));
	CHECK(SSL_write(a.ssl, "EXIT", 5) == 5);
	unit_log_reset();
	CHECK(exit_seen(&b));
	CHECK_LOG("announced exit");

	/* and behind a short one in the same record */
	CHECK(SSL_write(b.ssl, "INFO,x\0EXIT", 12) == 12);
	CHECK(exit_seen(&a));

	/* an exit that a read cuts in two */
	memset(big, 'x', 1021);
	memcpy(big + 1021, "\0EXIT", 6);
	CHECK(SSL_write(a.ssl, big, 1027) == 1027);
	CHECK(exit_seen(&b));

	/* a message that goes on in a record read later is still one */
	CHECK(SSL_write(a.ssl, "INFO,", 5) == 5);
	CHECK(!exit_seen(&b));
	CHECK(SSL_write(a.ssl, "EXIT", 5) == 5);
	CHECK(!exit_seen(&b));
	CHECK(SSL_write(a.ssl, "EXIT", 5) == 5);
	CHECK(exit_seen(&b));

	hs_end_free(&a);
	hs_end_free(&b);
	EVP_PKEY_free(ka);
	EVP_PKEY_free(kb);
	free(pa);
	free(pb);
}

/* Has @to, waiting for its PUSH_REPLY, taken what @from wrote it as the
 * end of the session? */
static bool pull_ended(struct hs_end *to)
{
	to->sess->ssl = to->ssl;
	to->sess->state = SESS_PULL;
	handle_pull_messages(to->sess);
	return to->sess->state == SESS_ERROR;
}

/* A server we pull from ends the session with RESTART or HALT, up or not;
 * a mesh peer cannot */
/* A session of a link named by another address says which it dials */
static void test_log_name(void)
{
	static struct session s;

	s.cfg.peer_spec = "h:1194";
	format_peer_name(&s);
	format_log_name(&s);
	CHECK(!strcmp(s.peer_name, "h:1194") && !strcmp(s.log_name, "h:1194"));
	s.cfg.peer_via = "h:443";
	format_log_name(&s);
	CHECK(!strcmp(s.peer_name, "h:1194") &&
	      !strcmp(s.log_name, "h:1194 via h:443"));
}

static void test_server_restart_halt(void)
{
	EVP_PKEY *ka = new_key(), *kb = new_key();
	char *pa = pin_of(ka), *pb = pin_of(kb);
	const struct peer_id a_peers[1] = {
		{ .name = "node-b", .pubkey_b64 = pb }
	};
	const struct peer_id b_peers[1] = {
		{ .name = "node-a", .pubkey_b64 = pa }
	};
	int one = 1;
	struct hs_end a, b;
	char big[1027];

	hs_end_init(&a, "a", ka, NULL, a_peers, &one, true);
	hs_end_init(&b, "b", kb, NULL, b_peers, &one, false);
	CHECK(hs_run(&a, &b));

	/* from a mesh peer: neither is anything */
	CHECK(SSL_write(b.ssl, "RESTART", 8) == 8);
	CHECK(SSL_write(b.ssl, "HALT", 5) == 5);
	CHECK(!exit_seen(&a));

	/* from the server: a restart, to the same remote */
	a.sess->cfg.pull = true;
	unit_log_reset();
	CHECK(SSL_write(b.ssl, "RESTART", 8) == 8);
	CHECK(exit_seen(&a) && a.sess->pushed_end == PUSHED_END_RESTART);
	CHECK_LOG("server pushed a restart: reconnecting\n");

	/* "[N]" asks for the next remote, "[P]" for nothing here */
	CHECK(SSL_write(b.ssl, "RESTART,[PN]", 13) == 13);
	CHECK(exit_seen(&a) && a.sess->pushed_end == PUSHED_END_RESTART_NEXT);
	CHECK(SSL_write(b.ssl, "RESTART,[P]", 12) == 12);
	CHECK(exit_seen(&a) && a.sess->pushed_end == PUSHED_END_RESTART);
	CHECK(SSL_write(b.ssl, "RESTART,N", 10) == 10);
	CHECK(exit_seen(&a) && a.sess->pushed_end == PUSHED_END_RESTART);

	/* a halt behind another message, cut in two by a read */
	memset(big, 'x', 1021);
	memcpy(big + 1021, "\0HALT", 6);
	CHECK(SSL_write(b.ssl, big, sizeof(big)) == sizeof(big));
	unit_log_reset();
	CHECK(exit_seen(&a) && a.sess->pushed_end == PUSHED_END_HALT);
	CHECK_LOG("server pushed a halt");

	/* "[N]" in two records, read by two passes: still the next one */
	a.sess->pushed_end = PUSHED_END_NONE;
	CHECK(SSL_write(b.ssl, "RESTART,[", 9) == 9);
	CHECK(!exit_seen(&a));
	CHECK(SSL_write(b.ssl, "N]", 3) == 3);
	CHECK(exit_seen(&a) && a.sess->pushed_end == PUSHED_END_RESTART_NEXT);

	/* a word that goes on in a later record is still one message */
	a.sess->pushed_end = PUSHED_END_NONE;
	CHECK(SSL_write(b.ssl, "INFO,", 5) == 5);
	CHECK(!exit_seen(&a));
	CHECK(SSL_write(b.ssl, "HALT", 5) == 5);
	CHECK(!exit_seen(&a) && a.sess->pushed_end == PUSHED_END_NONE);

	/* and before the PUSH_REPLY */
	CHECK(SSL_write(b.ssl, "HALT,bye", 9) == 9);
	CHECK(pull_ended(&a) && a.sess->pushed_end == PUSHED_END_HALT);
	CHECK(SSL_write(b.ssl, "RESTART,[N]", 12) == 12);
	CHECK(pull_ended(&a) && a.sess->pushed_end == PUSHED_END_RESTART_NEXT);

	hs_end_free(&a);
	hs_end_free(&b);
	EVP_PKEY_free(ka);
	EVP_PKEY_free(kb);
	free(pa);
	free(pb);
}

/* A raw key whose hash is pinned is still refused unless ML-DSA-65 */
static void test_rawkey_handshake_algorithm(void)
{
	EVP_PKEY *ka = new_key(), *ed = new_ed25519();
	char *pa = pin_of(ka), *ped = pin_of(ed);
	const struct peer_id a_peers[1] = {
		{ .name = "old", .pubkey_b64 = ped }
	};
	const struct peer_id e_peers[1] = {
		{ .name = "node-a", .pubkey_b64 = pa }
	};
	int one = 1;
	struct hs_end a, e;

	hs_end_init(&a, "a", ka, NULL, a_peers, &one, false);
	hs_end_init(&e, "e", ed, NULL, e_peers, &one, true);
	unit_log_reset();
	CHECK(!hs_run(&e, &a));
	CHECK_LOG("a: peer presented a raw key that is not ML-DSA-65");
	CHECK(!a.sess->matched_peer_name[0]);
	hs_end_free(&a);
	hs_end_free(&e);
	EVP_PKEY_free(ka);
	EVP_PKEY_free(ed);
	free(pa);
	free(ped);
}


static struct peer_id pin_peers[3] = {
	{ .name = "pinned", .vpn_ip4 = "10.0.0.2", .vpn_ip6 = "fd00::2" },
	{ .name = "free" },
	{ .name = "v4only", .vpn_ip4 = "10.0.0.3" },
};
static int pin_count = 3;

static int claim(const char *peer, const char *ip4, const char *ip6,
		 struct vpn_claim *c)
{
	struct session *s = new_session(pin_peers, &pin_count);
	int ret;

	s->cfg.local_vpn_ip4 = "10.0.0.1";
	s->cfg.local_vpn_ip6 = "fd00::1";
	snprintf(s->matched_peer_name, sizeof(s->matched_peer_name), "%s",
		 peer);
	memset(c, 0, sizeof(*c));
	c->has4 = ip4 && inet_pton(AF_INET, ip4, &c->a4) == 1;
	c->has6 = ip6 && inet_pton(AF_INET6, ip6, &c->a6) == 1;
	unit_log_reset();
	ret = vpn_claim_resolve(s, c);
	free(s);
	return ret;
}

static void test_vpn_claim_unacceptable(void)
{
	struct vpn_claim c;
	const char *bad4[] = { "0.1.2.3", "127.0.0.1", "224.0.0.1",
			       "255.255.255.255", "10.0.0.1" /* ours */ };
	const char *bad6[] = { "::", "::1", "ff02::1", "fe80::1",
			       "::ffff:10.0.0.9", "fd00::1" /* ours */ };

	for (size_t i = 0; i < sizeof(bad4) / sizeof(bad4[0]); i++) {
		CHECK(claim("free", bad4[i], NULL, &c) < 0);
		CHECK_LOG("peer claims unacceptable VPN IP");
	}
	for (size_t i = 0; i < sizeof(bad6) / sizeof(bad6[0]); i++) {
		CHECK(claim("free", NULL, bad6[i], &c) < 0);
		CHECK_LOG("peer claims unacceptable VPN IP");
	}
}

static void test_vpn_claim_pins(void)
{
	struct vpn_claim c;
	struct in_addr want4;
	struct in6_addr want6;

	/* unpinned or unmatched: any acceptable address */
	CHECK(claim("free", "10.0.0.9", "fd00::9", &c) == 0);
	CHECK(claim("", "10.0.0.9", NULL, &c) == 0);

	CHECK(claim("pinned", "10.0.0.2", "fd00::2", &c) == 0);
	CHECK(claim("pinned", "10.0.0.9", NULL, &c) < 0);
	CHECK_LOG("peer claims a VPN IP not pinned to <peer> 'pinned'");
	CHECK(claim("pinned", NULL, "fd00::9", &c) < 0);

	/* a pinned address left unannounced is adopted */
	CHECK(claim("pinned", NULL, NULL, &c) == 0);
	inet_pton(AF_INET, "10.0.0.2", &want4);
	inet_pton(AF_INET6, "fd00::2", &want6);
	CHECK(c.has4 && !memcmp(&c.a4, &want4, sizeof(want4)));
	CHECK(c.has6 && !memcmp(&c.a6, &want6, sizeof(want6)));

	/* a family without a pin cannot be claimed */
	CHECK(claim("v4only", "10.0.0.3", "fd00::3", &c) < 0);
	CHECK(claim("v4only", "10.0.0.3", NULL, &c) == 0);
	CHECK(c.has4 && !c.has6);
}

static void test_vpn_claim_live_count(void)
{
	struct vpn_claim c;

	/* a reload dropped the entry: no stale pin is read (its session is
	 * revoked by the reload) */
	pin_count = 2;
	CHECK(claim("v4only", "10.0.0.9", NULL, &c) == 0);
	pin_count = 0;
	CHECK(claim("pinned", "10.0.0.9", NULL, &c) == 0);
	pin_count = 3;
	CHECK(claim("pinned", "10.0.0.9", NULL, &c) < 0);
}

static void test_ack_names_session(void)
{
	const uint8_t sid[SESSION_ID_SIZE] = { 1, 2, 3, 4, 5, 6, 7, 8 };
	uint8_t p[1 + 2 * 4 + SESSION_ID_SIZE] = { 2 };

	memcpy(p + 1 + 2 * 4, sid, SESSION_ID_SIZE);
	CHECK(ack_names_session(p, sizeof(p), sid) == 1);
	/* another session acknowledged */
	p[sizeof(p) - 1] ^= 1;
	CHECK(ack_names_session(p, sizeof(p), sid) == -1);
	/* cut short */
	CHECK(ack_names_session(p, sizeof(p) - 1, sid) == -1);
	CHECK(ack_names_session(p, 0, sid) == -1);
	/* no ACKs */
	p[0] = 0;
	CHECK(ack_names_session(p, 1, sid) == 0);
}

/* A responder takes no TLS data before its session id is echoed */
static void test_control_payload_allowed(void)
{
	struct session s = { 0 };

	CHECK(!control_payload_allowed(&s, P_CONTROL_V1));
	/* resets and ACKs still flow, so the echo can arrive */
	CHECK(control_payload_allowed(&s, P_CONTROL_HARD_RESET_CLIENT_V2));
	CHECK(control_payload_allowed(&s, P_ACK_V1));
	s.peer_echoed_sid = true;
	CHECK(control_payload_allowed(&s, P_CONTROL_V1));
	/* an initiator learned the responder's id from its reply */
	s.peer_echoed_sid = false;
	s.cfg.is_initiator = true;
	CHECK(control_payload_allowed(&s, P_CONTROL_V1));
}

static int tls_start_calls;
static bool tls_start_answer;

static bool count_tls_start(struct session *sess, void *arg)
{
	(void)sess;
	(void)arg;
	tls_start_calls++;
	return tls_start_answer;
}

/* The owner is asked once, when a responder takes its first TLS data */
static void test_tls_start_allowed(void)
{
	struct session s = { 0 };

	s.cfg.tls_start = count_tls_start;
	tls_start_calls = 0;
	tls_start_answer = true;
	/* resets and ACKs do not start the handshake */
	CHECK(tls_start_allowed(&s, P_CONTROL_HARD_RESET_CLIENT_V2));
	CHECK(tls_start_allowed(&s, P_ACK_V1));
	CHECK(tls_start_calls == 0);
	CHECK(tls_start_allowed(&s, P_CONTROL_V1));
	CHECK(tls_start_allowed(&s, P_CONTROL_V1));
	CHECK(tls_start_calls == 1 && s.tls_started);

	/* refused: the session fails */
	memset(&s, 0, sizeof(s));
	s.cfg.tls_start = count_tls_start;
	tls_start_answer = false;
	CHECK(!tls_start_allowed(&s, P_CONTROL_V1));
	CHECK(s.state == SESS_ERROR && !s.tls_started);

	/* an initiator is never asked */
	memset(&s, 0, sizeof(s));
	s.cfg.tls_start = count_tls_start;
	s.cfg.is_initiator = true;
	tls_start_calls = 0;
	CHECK(tls_start_allowed(&s, P_CONTROL_V1));
	CHECK(tls_start_calls == 0);
}

/* The initiator's end of a test tls-crypt link to a responder */
struct gate_link {
	struct tls_wrap_key init;
	struct tls_crypt_pid pid;
	uint8_t peer_sid[SESSION_ID_SIZE];
};

/* Send @opcode with control @payload over @l to responder @s */
static void gate_send_key(struct gate_link *l, struct session *s,
			  uint8_t opcode, uint8_t key_id,
			  const uint8_t *payload, size_t len)
{
	uint8_t plain[128], wire[256];
	int n;

	plain[0] = pkt_header_encode(opcode, key_id);
	memcpy(plain + 1, l->peer_sid, SESSION_ID_SIZE);
	memcpy(plain + 1 + SESSION_ID_SIZE, payload, len);
	n = tls_crypt_wrap(&l->init, &l->pid, plain, 1 + SESSION_ID_SIZE + len,
			   wire, sizeof(wire));
	if (n < 0)
		exit(2);
	session_recv_packet(s, wire, (size_t)n, NULL, 0);
}

static void gate_send(struct gate_link *l, struct session *s, uint8_t opcode,
		      const uint8_t *payload, size_t len)
{
	gate_send_key(l, s, opcode, 0, payload, len);
}

/* A CONTROL payload, packet id 1: no ACKs, or one naming @sid */
static size_t gate_control(uint8_t *out, const uint8_t *sid)
{
	size_t n = 0;

	out[n++] = sid ? 1 : 0;
	if (sid) {
		memset(out + n, 0, 4); /* acknowledges our packet 0 */
		n += 4;
		memcpy(out + n, sid, SESSION_ID_SIZE);
		n += SESSION_ID_SIZE;
	}
	memcpy(out + n, "\0\0\0\1x", 5);
	return n + 5;
}

/* How many control packets @s holds received, not yet delivered */
static int recv_held(const struct session *s)
{
	int n = 0;

	for (int i = 0; i < REL_RECV_CAPACITY; i++)
		n += s->rel_recv.recv[i].active;
	return n;
}

/* A responder takes no TLS data before the initiator echoes its session
 * id, nor without the owner's leave */
static void test_echo_gate(void)
{
	struct gate_link l = { 0 };
	struct session *s = new_session(NULL, NULL);
	uint8_t other[SESSION_ID_SIZE], pl[64];
	size_t n;

	memset(l.init.ka_enc, 1, 32);
	memset(l.init.ke_enc, 2, 32);
	memset(l.peer_sid, 3, SESSION_ID_SIZE);
	memcpy(s->cfg.wrap_key.ka_dec, l.init.ka_enc, 32);
	memcpy(s->cfg.wrap_key.ke_dec, l.init.ke_enc, 32);
	memset(s->session_id, 4, SESSION_ID_SIZE);
	memset(other, 5, SESSION_ID_SIZE);
	reliable_init(&s->rel_send);
	reliable_init(&s->rel_recv);
	s->cfg.tls_start = count_tls_start;
	tls_start_calls = 0;

	/* TLS data before the echo: dropped, and so not acknowledged: the
	 * initiator sends it again */
	n = gate_control(pl, NULL);
	gate_send(&l, s, P_CONTROL_V1, pl, n);
	CHECK(s->peer_session_id_known && !s->peer_echoed_sid);
	CHECK(recv_held(s) == 0 && tls_start_calls == 0);

	/* ACKs naming another session: dropped outright */
	n = gate_control(pl, other);
	gate_send(&l, s, P_CONTROL_V1, pl, n);
	CHECK(!s->peer_echoed_sid && recv_held(s) == 0);

	/* an ACK naming ours opens the gate */
	pl[0] = 1;
	memset(pl + 1, 0, 4);
	memcpy(pl + 5, s->session_id, SESSION_ID_SIZE);
	gate_send(&l, s, P_ACK_V1, pl, 5 + SESSION_ID_SIZE);
	CHECK(s->peer_echoed_sid);

	/* the retransmitted TLS data is taken (held: packet 0 is still
	 * missing), once the owner agrees */
	tls_start_answer = true;
	n = gate_control(pl, NULL);
	gate_send(&l, s, P_CONTROL_V1, pl, n);
	CHECK(tls_start_calls == 1 && s->tls_started);
	CHECK(recv_held(s) == 1 && s->state != SESS_ERROR);
	free(s);

	/* the owner refusing fails the session, taking nothing */
	s = new_session(NULL, NULL);
	memcpy(s->cfg.wrap_key.ka_dec, l.init.ka_enc, 32);
	memcpy(s->cfg.wrap_key.ke_dec, l.init.ke_enc, 32);
	memset(s->session_id, 4, SESSION_ID_SIZE);
	reliable_init(&s->rel_send);
	reliable_init(&s->rel_recv);
	s->cfg.tls_start = count_tls_start;
	tls_start_answer = false;
	n = gate_control(pl, s->session_id);
	gate_send(&l, s, P_CONTROL_V1, pl, n);
	CHECK(s->peer_echoed_sid && s->state == SESS_ERROR);
	CHECK(recv_held(s) == 0);
	/* nor does it ask again for the rest of the flight, which the owner
	 * would now let through */
	tls_start_answer = true;
	tls_start_calls = 0;
	gate_send(&l, s, P_CONTROL_V1, pl, n);
	CHECK(tls_start_calls == 0 && !s->tls_started && recv_held(s) == 0);
	free(s);
}

/* A control packet that comes again is acknowledged again, at once: the
 * ACK of the first was lost, and nothing else may be due to carry one.
 * A responder does so only once the initiator has echoed its session id */
static void test_duplicate_reack(void)
{
	struct gate_link l = { 0 };
	struct session *s = new_session(NULL, NULL);
	uint8_t pl[64];
	size_t n;

	memset(l.init.ka_enc, 1, 32);
	memset(l.init.ke_enc, 2, 32);
	memset(l.peer_sid, 3, SESSION_ID_SIZE);
	memcpy(s->cfg.wrap_key.ka_dec, l.init.ka_enc, 32);
	memcpy(s->cfg.wrap_key.ke_dec, l.init.ke_enc, 32);
	memset(s->session_id, 4, SESSION_ID_SIZE);
	reliable_init(&s->rel_send);
	reliable_init(&s->rel_recv);

	/* packet 1 is held (packet 0 is missing) and acknowledged */
	n = gate_control(pl, NULL);
	gate_send(&l, s, P_CONTROL_HARD_RESET_CLIENT_V2, pl, n);
	CHECK(recv_held(s) == 1 && s->rel_recv.pending_acks.n == 0);

	/* again, from an initiator that has not echoed our session id: not
	 * held twice, and its ACK waits for our next packet */
	gate_send(&l, s, P_CONTROL_HARD_RESET_CLIENT_V2, pl, n);
	CHECK(!s->peer_echoed_sid && recv_held(s) == 1);
	CHECK(s->rel_recv.pending_acks.n == 1);

	/* again, with the echo: the ACKs are sent, none left queued */
	n = gate_control(pl, s->session_id);
	gate_send(&l, s, P_CONTROL_HARD_RESET_CLIENT_V2, pl, n);
	CHECK(s->peer_echoed_sid && recv_held(s) == 1);
	CHECK(s->rel_recv.pending_acks.n == 0);
	free(s);
}

/* A pushed redirect-gateway works on the local flags, as in stock */
static void test_pushed_redirect_gateway(void)
{
	struct session *s = new_session(NULL, NULL);
	char o[64];

	/* pushed alone: IPv4, and IPv6 only when asked for */
	snprintf(o, sizeof(o), "redirect-gateway def1");
	apply_push_reply(s, o);
	CHECK(s->redirect_gw4 && !s->redirect_gw6);

	s->redirect_gw4 = false;
	snprintf(o, sizeof(o), "redirect-gateway ipv6 !ipv4");
	apply_push_reply(s, o);
	CHECK(!s->redirect_gw4 && s->redirect_gw6);

	/* "!ipv4" takes a local IPv4 redirect back */
	s->redirect_gw4 = true;
	s->redirect_gw6 = false;
	snprintf(o, sizeof(o), "redirect-gateway ipv6 !ipv4");
	apply_push_reply(s, o);
	CHECK(!s->redirect_gw4 && s->redirect_gw6);
	free(s);
}

static void test_rekey_identity(void)
{
	struct session *s = new_session(NULL, NULL);

	/* the first handshake fixes the identity */
	snprintf(s->matched_peer_name, sizeof(s->matched_peer_name), "a");
	s->matched_id_kind = SESSION_ID_CERT;
	memset(s->matched_id, 1, 32);
	CHECK(session_check_identity(s) == 0);
	CHECK(s->auth_identity_set && !strcmp(s->auth_peer_name, "a"));
	CHECK(session_check_identity(s) == 0); /* same peer on rekey */

	/* another fingerprint under the same name */
	s->matched_id[0] = 2;
	unit_log_reset();
	CHECK(session_check_identity(s) < 0);
	CHECK_LOG("presented a different identity on rekey");
	/* no pinned identity instead of the fingerprint */
	memset(s->matched_id, 1, 32);
	s->matched_id_kind = SESSION_ID_NONE;
	CHECK(session_check_identity(s) < 0);
	/* the same 32 bytes as a raw-key hash: not the same identity */
	s->matched_id_kind = SESSION_ID_RAWKEY;
	CHECK(session_check_identity(s) < 0);
	/* another <peer> */
	s->matched_id_kind = SESSION_ID_CERT;
	snprintf(s->matched_peer_name, sizeof(s->matched_peer_name), "b");
	CHECK(session_check_identity(s) < 0);
	free(s);
}

/* A raw-key peer is held to its key across rekeys, not just its name */
static void test_rekey_identity_rawkey(void)
{
	struct session *s = new_session(NULL, NULL);

	snprintf(s->matched_peer_name, sizeof(s->matched_peer_name), "a");
	s->matched_id_kind = SESSION_ID_RAWKEY;
	memset(s->matched_id, 7, 32);
	CHECK(session_check_identity(s) == 0);
	CHECK(s->auth_id_kind == SESSION_ID_RAWKEY);
	CHECK(session_check_identity(s) == 0);

	/* a different key under the same <peer> name */
	s->matched_id[31] ^= 1;
	unit_log_reset();
	CHECK(session_check_identity(s) < 0);
	CHECK_LOG("presented a different identity on rekey");
	free(s);
}

/* What the sessions send */
static struct {
	int n;
	uint8_t pkt[8][MAX_PKT_SIZE + 128];
	size_t len[8];
} outbox;

int test_socket_send(ldco_context_t *dco, ldco_socket_t *sock,
		     const uint8_t *pkt, size_t len, const struct sockaddr *dst,
		     socklen_t dstlen)
{
	(void)dco;
	(void)sock;
	(void)dst;
	(void)dstlen;
	if (outbox.n < 8 && len <= sizeof(outbox.pkt[0])) {
		memcpy(outbox.pkt[outbox.n], pkt, len);
		outbox.len[outbox.n++] = len;
	}
	return 0;
}

/* Sent packet @i of @s: its opcode and key id, the one id it acknowledges
 * (-1 for none) and, for a control packet, its packet id */
struct sent_pkt {
	uint8_t opcode, key_id;
	int64_t ack, pkt_id;
};

static struct sent_pkt sent_decode(const struct session *s, int i)
{
	struct tls_wrap_key k = { 0 };
	struct sent_pkt r = { .ack = -1, .pkt_id = -1 };
	uint8_t plain[MAX_PKT_SIZE];
	size_t n, at = 1;
	uint32_t v;

	memcpy(k.ka_dec, s->cfg.wrap_key.ka_enc, 32);
	memcpy(k.ke_dec, s->cfg.wrap_key.ke_enc, 32);
	if (tls_crypt_unwrap(&k, outbox.pkt[i], outbox.len[i], plain, &n) < 0) {
		fprintf(stderr, "sent packet %d does not unwrap\n", i);
		exit(2);
	}
	pkt_header_decode(outbox.pkt[i][0], &r.opcode, &r.key_id);
	if (plain[0] == 1) {
		memcpy(&v, plain + 1, 4);
		r.ack = ntohl(v);
	}
	at += plain[0] ? 4 * plain[0] + SESSION_ID_SIZE : 0;
	if (r.opcode != P_ACK_V1 && at + 4 <= n) {
		memcpy(&v, plain + at, 4);
		r.pkt_id = ntohl(v);
	}
	return r;
}

/* A control payload: no ACKs, packet id @pkt_id, then @len bytes */
static size_t ctl(uint8_t *out, uint32_t pkt_id, const void *data, size_t len)
{
	uint32_t v = htonl(pkt_id);

	out[0] = 0;
	memcpy(out + 1, &v, 4);
	if (len)
		memcpy(out + 5, data, len);
	return 5 + len;
}

/* A responder session on @l whose key @key_id is up, its peer's session id
 * known and echoed: what a completed handshake leaves */
static struct session *up_session(struct gate_link *l, SSL_CTX *ctx,
				  uint8_t key_id)
{
	struct session *s = new_session(NULL, NULL);

	memset(l, 0, sizeof(*l));
	memset(l->init.ka_enc, 1, 32);
	memset(l->init.ke_enc, 2, 32);
	memset(l->peer_sid, 3, SESSION_ID_SIZE);
	memcpy(s->cfg.wrap_key.ka_dec, l->init.ka_enc, 32);
	memcpy(s->cfg.wrap_key.ke_dec, l->init.ke_enc, 32);
	memset(s->cfg.wrap_key.ka_enc, 6, 32);
	memset(s->cfg.wrap_key.ke_enc, 7, 32);
	memset(s->session_id, 4, SESSION_ID_SIZE);
	memcpy(s->peer_session_id, l->peer_sid, SESSION_ID_SIZE);
	s->peer_session_id_known = true;
	s->peer_echoed_sid = true;
	s->tls_started = true;
	reliable_init(&s->rel_send);
	reliable_init(&s->rel_recv);
	/* the old stream had moved on */
	s->rel_recv.recv_next_id = 5;
	s->rel_send.send_next_id = 4;
	s->ssl_ctx = ctx;
	s->key_id = key_id;
	s->state = SESS_ACTIVE;
	return s;
}

static void up_free(struct session *s)
{
	SSL_free(s->ssl);
	free(s);
}

static void send_reset(struct gate_link *l, struct session *s, uint8_t key_id,
		       uint32_t pkt_id)
{
	uint8_t pl[8];

	outbox.n = 0;
	/* ctl() fills it before the call */
	/* cppcheck-suppress uninitvar */
	gate_send_key(l, s, P_CONTROL_SOFT_RESET_V1, key_id, pl,
		      ctl(pl, pkt_id, NULL, 0));
}

/* Nothing changed and nothing went out */
static void check_untouched(const struct session *s, uint8_t key_id)
{
	CHECK(s->key_id == key_id && !s->rekeying && s->state == SESS_ACTIVE);
	CHECK(s->rel_recv.recv_next_id == 5 && s->rel_send.send_next_id == 4);
	CHECK(outbox.n == 0);
}

/* The peer's SOFT_RESET for the next key starts the rekey on our side */
static void test_soft_reset_join(void)
{
	SSL_CTX *ctx = SSL_CTX_new(TLS_method());
	struct gate_link l;
	struct session *s = up_session(&l, ctx, 1);
	struct sent_pkt p;

	unit_log_reset();
	send_reset(&l, s, 2, 0);
	CHECK(s->key_id == 2 && s->rekeying && s->state == SESS_TLS_HANDSHAKE);
	CHECK_LOG("rekey: peer renegotiates (key_id 2)");
	/* the reset was packet 0 of its stream */
	CHECK(s->rel_recv.recv_next_id == 1 && recv_held(s) == 0);
	/* ours, packet 0 of our new stream, carries the ACK of it */
	CHECK(s->rel_send.send_next_id == 1);
	CHECK(s->rel_send.send[0].active && s->rel_send.send[0].packet_id == 0 &&
	      s->rel_send.send[0].opcode == P_CONTROL_SOFT_RESET_V1);
	CHECK(outbox.n == 1);
	p = sent_decode(s, 0);
	CHECK(p.opcode == P_CONTROL_SOFT_RESET_V1 && p.key_id == 2);
	CHECK(p.pkt_id == 0 && p.ack == 0);
	up_free(s);

	/* key ids wrap from 7 to 1: 0 is never a renegotiated key */
	s = up_session(&l, ctx, 7);
	send_reset(&l, s, 0, 0);
	check_untouched(s, 7);
	send_reset(&l, s, 1, 0);
	CHECK(s->key_id == 1 && s->rekeying);
	up_free(s);
	SSL_CTX_free(ctx);
}

/* A reset that is not packet 0, or for a key that is neither the next nor
 * the current one, changes nothing and is not acknowledged */
static void test_soft_reset_ignored(void)
{
	SSL_CTX *ctx = SSL_CTX_new(TLS_method());
	struct gate_link l;
	struct session *s = up_session(&l, ctx, 1);

	send_reset(&l, s, 2, 1);
	check_untouched(s, 1);
	send_reset(&l, s, 3, 0);
	check_untouched(s, 1);
	up_free(s);

	/* nor does the next key's reset do anything before a key is up */
	s = up_session(&l, ctx, 1);
	s->state = SESS_TLS_HANDSHAKE;
	send_reset(&l, s, 2, 0);
	CHECK(s->key_id == 1 && !s->rekeying && s->state == SESS_TLS_HANDSHAKE);
	CHECK(s->rel_recv.recv_next_id == 5 && outbox.n == 0);
	up_free(s);
	SSL_CTX_free(ctx);
}

/* The current key's reset again: acknowledged again, and nothing else */
static void test_soft_reset_again(void)
{
	SSL_CTX *ctx = SSL_CTX_new(TLS_method());
	struct gate_link l;
	struct session *s = up_session(&l, ctx, 2);
	struct sent_pkt p;

	/* the rekey is done, but our ACK of the reset was lost */
	send_reset(&l, s, 2, 0);
	CHECK(s->key_id == 2 && !s->rekeying && s->state == SESS_ACTIVE);
	CHECK(s->rel_recv.recv_next_id == 5 && s->rel_send.send_next_id == 4);
	CHECK(outbox.n == 1);
	p = sent_decode(s, 0);
	CHECK(p.opcode == P_ACK_V1 && p.key_id == 2 && p.ack == 0);
	up_free(s);

	/* still rekeying: no second rekey */
	s = up_session(&l, ctx, 2);
	s->rekeying = true;
	s->state = SESS_TLS_HANDSHAKE;
	s->rel_recv.recv_next_id = 1;
	send_reset(&l, s, 2, 0);
	CHECK(s->key_id == 2 && s->rel_recv.recv_next_id == 1);
	CHECK(s->rel_send.send_next_id == 4);
	CHECK(outbox.n == 1);
	p = sent_decode(s, 0);
	CHECK(p.opcode == P_ACK_V1 && p.ack == 0);

	/* both sides reset at once: theirs is packet 0 of what we receive */
	s->rel_recv.recv_next_id = 0;
	send_reset(&l, s, 2, 0);
	CHECK(s->rel_recv.recv_next_id == 1);
	CHECK(outbox.n == 1 && sent_decode(s, 0).ack == 0);
	up_free(s);
	SSL_CTX_free(ctx);
}

/* We started the rekey; the peer's reset is late, and its first TLS packets
 * came ahead of it */
static struct session *overtaken(struct gate_link *l, SSL_CTX *ctx)
{
	struct session *s = up_session(l, ctx, 1);

	if (rekey_begin(s) < 0) {
		fprintf(stderr, "rekey_begin() failed\n");
		exit(2);
	}
	return s;
}

/* Packets that came ahead of the reset are delivered once it arrives, in
 * order, and only those the receive gates let in */
static void test_soft_reset_releases(void)
{
	SSL_CTX *ctx = SSL_CTX_new(TLS_method());
	struct gate_link l;
	struct session *s = overtaken(&l, ctx);
	uint8_t pl[16];

	/* a TLS record header in two parts: out of order, it is not one */
	outbox.n = 0;
	/* ctl() fills it before the call */
	/* cppcheck-suppress uninitvar */
	gate_send_key(&l, s, P_CONTROL_V1, 2, pl, ctl(pl, 2, "\x00\x10", 2));
	gate_send_key(&l, s, P_CONTROL_V1, 2, pl, ctl(pl, 1, "\x16\x03\x01", 3));
	CHECK(recv_held(s) == 2 && s->rel_recv.recv_next_id == 0);
	CHECK(outbox.n == 2 && sent_decode(s, 0).ack == 2 &&
	      sent_decode(s, 1).ack == 1);

	send_reset(&l, s, 2, 0);
	CHECK(s->rel_recv.recv_next_id == 3 && recv_held(s) == 0);
	/* TLS took the five bytes as one header and waits for the record */
	CHECK(s->state == SESS_TLS_HANDSHAKE);
	CHECK(BIO_ctrl_pending(SSL_get_rbio(s->ssl)) == 0);
	CHECK(outbox.n == 1 && sent_decode(s, 0).ack == 0);
	up_free(s);

	/* before the peer echoes our session id, its TLS data is not held,
	 * so the reset has nothing to release */
	s = overtaken(&l, ctx);
	s->peer_echoed_sid = false;
	gate_send_key(&l, s, P_CONTROL_V1, 2, pl, ctl(pl, 1, "\x16\x03\x01", 3));
	CHECK(recv_held(s) == 0);
	send_reset(&l, s, 2, 0);
	CHECK(s->rel_recv.recv_next_id == 1 && recv_held(s) == 0);
	CHECK(BIO_ctrl_pending(SSL_get_rbio(s->ssl)) == 0);
	up_free(s);

	/* nor TLS data the owner refuses: the session fails, taking nothing */
	s = overtaken(&l, ctx);
	s->tls_started = false;
	s->cfg.tls_start = count_tls_start;
	tls_start_answer = false;
	gate_send_key(&l, s, P_CONTROL_V1, 2, pl, ctl(pl, 1, "\x16\x03\x01", 3));
	CHECK(s->state == SESS_ERROR && recv_held(s) == 0);
	send_reset(&l, s, 2, 0);
	CHECK(s->rel_recv.recv_next_id == 0 && outbox.n == 0);
	up_free(s);
	SSL_CTX_free(ctx);
}

/* A server cannot load code or put a filter on our sockets: wire-plugin
 * and wire-filter are local options, and a push of them changes nothing */
static void test_push_local_only(void)
{
	struct session *s = new_session(NULL, NULL);
	char opts[] = "ifconfig 10.8.0.2 255.255.255.0,peer-id 1,"
		      "key-derivation tls-ekm,wire-plugin /tmp/x.so,"
		      "wire-filter xor 01";

	s->cfg.ifname = "uvpn0";
	CHECK(apply_push_reply(s, opts) == 0);
	CHECK_LOG("pushed 'wire-plugin /tmp/x.so' (unsupported");
	CHECK_LOG("pushed 'wire-filter xor 01' (unsupported");
	free(s);
}

/* A data-ciphers list keeps what uvpn can use, in order, each once; the
 * default puts AES first */
static void test_data_ciphers_parse(void)
{
	ldco_cipher_t c[MAX_DATA_CIPHERS];

	CHECK(data_ciphers_parse(NULL, c, true) == 2);
	CHECK(c[0] == LDCO_CIPHER_AES_GCM &&
	      c[1] == LDCO_CIPHER_CHACHA20_POLY1305);

	CHECK(data_ciphers_parse("chacha20-poly1305:AES-128-GCM:aes-256-gcm:"
				 "CHACHA20-POLY1305",
				 c, true) == 2);
	CHECK(c[0] == LDCO_CIPHER_CHACHA20_POLY1305 &&
	      c[1] == LDCO_CIPHER_AES_GCM);
	CHECK_LOG("skipping AES-128-GCM, which uvpn cannot use");

	/* stock's DEFAULT and '?' */
	unit_log_reset();
	CHECK(data_ciphers_parse("DEFAULT:AES-192-CBC", c, true) == 2);
	CHECK(c[0] == LDCO_CIPHER_AES_GCM);
	CHECK_LOG("skipping AES-192-CBC");
	CHECK(data_ciphers_parse("CHACHA20-POLY1305:DEFAULT", c, true) == 2);
	CHECK(c[0] == LDCO_CIPHER_CHACHA20_POLY1305 &&
	      c[1] == LDCO_CIPHER_AES_GCM);
	CHECK(data_ciphers_parse("AES-256-GCM:?CHACHA20-POLY1305:?BF-CBC", c,
				 true) == 2);
	CHECK(c[0] == LDCO_CIPHER_AES_GCM &&
	      c[1] == LDCO_CIPHER_CHACHA20_POLY1305);
	CHECK(data_ciphers_parse("?", c, true) == 0);

	unit_log_reset();
	CHECK(data_ciphers_parse("AES-128-GCM", c, false) == 0);
	CHECK(data_ciphers_parse("", c, true) == 0);
	CHECK(data_ciphers_parse("AES-256-GCM-X", c, true) == 0);
	CHECK(!unit_log_has("skipping AES-128-GCM"));
}

/* A peer's list is names only: no config syntax */
static void test_data_ciphers_from_peer(void)
{
	ldco_cipher_t c[MAX_DATA_CIPHERS];

	CHECK(data_ciphers_from_peer("AES-128-GCM:CHACHA20-POLY1305:"
				     "AES-256-GCM:CHACHA20-POLY1305",
				     c) == 2);
	CHECK(c[0] == LDCO_CIPHER_CHACHA20_POLY1305 &&
	      c[1] == LDCO_CIPHER_AES_GCM);
	CHECK(data_ciphers_from_peer("DEFAULT:?CHACHA20-POLY1305", c) == 0);
	CHECK(data_ciphers_from_peer("", c) == 0);
}

/* Peer-info @s, as km2_read() hands it on */
#define PI(s) (const uint8_t *)(s), strlen(s)

/* The data cipher is the TLS server's first that the TLS client offers;
 * a server we pull from pushes its own instead */
static void test_choose_cipher(void)
{
	SSL_CTX *ctx = SSL_CTX_new(TLS_method());
	struct session *s = new_session(NULL, NULL);

	s->ssl = SSL_new(ctx);
	s->ciphers[0] = LDCO_CIPHER_CHACHA20_POLY1305;
	s->ciphers[1] = LDCO_CIPHER_AES_GCM;

	/* we are the TLS server: our order */
	SSL_set_accept_state(s->ssl);
	CHECK(choose_cipher(s, PI("IV_CIPHERS=AES-256-GCM:CHACHA20-POLY1305\n"
				  "IV_PROTO=174\n")) == 0);
	CHECK(s->cipher == LDCO_CIPHER_CHACHA20_POLY1305);

	/* the TLS client: the peer's order, past what we do not know */
	SSL_set_connect_state(s->ssl);
	CHECK(choose_cipher(s, PI("IV_CIPHERS=AES-128-GCM:AES-256-GCM:"
				  "CHACHA20-POLY1305\n")) == 0);
	CHECK(s->cipher == LDCO_CIPHER_AES_GCM);

	/* a peer that names none offers AES-256-GCM */
	CHECK(choose_cipher(s, PI("IV_PROTO=174\n")) == 0);
	CHECK(s->cipher == LDCO_CIPHER_AES_GCM);

	/* an older uvpn offers ChaCha but installs AES, whoever decides */
	SSL_set_accept_state(s->ssl);
	CHECK(choose_cipher(s, PI("IV_CIPHERS=AES-256-GCM:CHACHA20-POLY1305\n"
				  "IV_ID=7\n")) == 0);
	CHECK(s->cipher == LDCO_CIPHER_AES_GCM);
	CHECK(choose_cipher(s, PI("IV_CIPHERS=AES-256-GCM:CHACHA20-POLY1305\n"
				  "IV_ID=7\nIV_UVPN_NCP=1\n")) == 0);
	CHECK(s->cipher == LDCO_CIPHER_CHACHA20_POLY1305);
	SSL_set_connect_state(s->ssl);
	CHECK(choose_cipher(s, PI("IV_CIPHERS=CHACHA20-POLY1305:AES-256-GCM\n"
				  "IV_ID=7\n")) == 0);
	CHECK(s->cipher == LDCO_CIPHER_AES_GCM);

	/* none in common */
	s->cipher_count = 1;
	CHECK(choose_cipher(s, PI("IV_CIPHERS=AES-256-GCM:AES-128-GCM\n")) ==
	      -1);
	CHECK_LOG("no data cipher in common with the peer");

	/* pulling: the server's push decides */
	s->cfg.pull = s->cfg.is_initiator = true;
	s->cipher = LDCO_CIPHER_AES_GCM;
	CHECK(choose_cipher(s, PI("IV_CIPHERS=AES-256-GCM\n")) == 0);
	CHECK(s->cipher == LDCO_CIPHER_AES_GCM);

	SSL_free(s->ssl);
	SSL_CTX_free(ctx);
	free(s);
}

/* @from's key exchange, read by @to */
static void km2_pass(struct hs_end *from, struct hs_end *to)
{
	CHECK(km2_write(from->sess) == 0);
	CHECK(km2_read(to->sess) == KM2_OK);
}

/* A rekey keeps the session's cipher, whatever either end offers by then */
static void test_rekey_keeps_cipher(void)
{
	EVP_PKEY *ka = new_key(), *kb = new_key();
	char *pa = pin_of(ka), *pb = pin_of(kb);
	const struct peer_id a_peers[1] = {
		{ .name = "node-b", .pubkey_b64 = pb }
	};
	const struct peer_id b_peers[1] = {
		{ .name = "node-a", .pubkey_b64 = pa }
	};
	int one = 1;
	struct hs_end a, b;

	hs_end_init(&a, "a", ka, NULL, a_peers, &one, false);
	hs_end_init(&b, "b", kb, NULL, b_peers, &one, true);
	CHECK(hs_run(&b, &a));
	a.sess->ssl = a.ssl;
	b.sess->ssl = b.ssl;

	/* a, the TLS server, decides */
	a.sess->cipher = b.sess->cipher = LDCO_CIPHER_CHACHA20_POLY1305;
	km2_pass(&b, &a);
	km2_pass(&a, &b);
	CHECK(a.sess->cipher == LDCO_CIPHER_AES_GCM);
	CHECK(b.sess->cipher == LDCO_CIPHER_AES_GCM);

	for (int i = 0; i < 2; i++) {
		struct session *s = i ? b.sess : a.sess;

		s->rekeying = true;
		s->ciphers[0] = LDCO_CIPHER_CHACHA20_POLY1305;
		s->cipher_count = 1;
	}
	km2_pass(&b, &a);
	km2_pass(&a, &b);
	CHECK(a.sess->cipher == LDCO_CIPHER_AES_GCM);
	CHECK(b.sess->cipher == LDCO_CIPHER_AES_GCM);

	hs_end_free(&a);
	hs_end_free(&b);
	EVP_PKEY_free(ka);
	EVP_PKEY_free(kb);
	free(pa);
	free(pb);
}

/* A server's pushed cipher must be one of data-ciphers; one that pushes
 * none uses AES-256-GCM, which data-ciphers must then offer */
static void test_push_cipher(void)
{
	static const char *const refused[] = {
		"cipher AES-128-GCM",
		"cipher AES-256-GCM:CHACHA20-POLY1305",
		"cipher ?CHACHA20-POLY1305",
		"cipher DEFAULT",
	};
	struct session *s;
	char opts[256];

	s = new_session(NULL, NULL);
	s->cfg.ifname = "uvpn0";
	snprintf(opts, sizeof(opts),
		 "ifconfig 10.8.0.2 255.255.255.0,"
		 "peer-id 1,key-derivation tls-ekm,"
		 "cipher CHACHA20-POLY1305");
	CHECK(apply_push_reply(s, opts) == 0);
	CHECK(s->cipher == LDCO_CIPHER_CHACHA20_POLY1305);
	free(s);

	for (size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
		s = new_session(NULL, NULL);
		s->cfg.ifname = "uvpn0";
		snprintf(opts, sizeof(opts),
			 "ifconfig 10.8.0.2 255.255.255.0,peer-id 1,"
			 "key-derivation tls-ekm,%s",
			 refused[i]);
		CHECK(apply_push_reply(s, opts) == -1);
		CHECK_LOG("which data-ciphers does not offer");
		free(s);
	}

	/* data-ciphers CHACHA20-POLY1305 alone */
	s = new_session(NULL, NULL);
	s->cfg.ifname = "uvpn0";
	s->ciphers[0] = LDCO_CIPHER_CHACHA20_POLY1305;
	s->cipher_count = 1;
	snprintf(opts, sizeof(opts),
		 "ifconfig 10.8.0.2 255.255.255.0,"
		 "peer-id 1,key-derivation tls-ekm");
	CHECK(apply_push_reply(s, opts) == -1);
	CHECK_LOG("pushed no cipher");
	free(s);
}

/* A wire filter's overhead comes off the TLS each control packet carries */
static void test_control_chunk_overhead(void)
{
	static const uint8_t tls[2000];
	struct gate_link l;
	size_t full[2];

	for (int i = 0; i < 2; i++) {
		struct session *s = up_session(&l, NULL, 0);

		s->bio_out = BIO_new(BIO_s_mem());
		if (!s->bio_out || BIO_write(s->bio_out, tls, sizeof(tls)) < 0)
			exit(2);
		session_set_wire_overhead(i ? 100 : 0);
		outbox.n = 0;
		flush_tls_output(s);
		CHECK(outbox.n == 2);
		full[i] = outbox.len[0];
		BIO_free(s->bio_out);
		up_free(s);
	}
	session_set_wire_overhead(0);
	CHECK(full[0] <= CTL_MAX_WIRE &&
	      full[0] > CTL_MAX_WIRE - CTL_MAX_OVERHEAD);
	CHECK(full[1] == full[0] - 100);
}

int main(void)
{
	unit_init();
	RUN(test_peer_entry_accept);
	RUN(test_peer_entry_accept_rpk);
	RUN(test_rawkey_handshake);
	RUN(test_rawkey_handshake_algorithm);
	RUN(test_exit_after_messages);
	RUN(test_log_name);
	RUN(test_server_restart_halt);
	RUN(test_vpn_claim_unacceptable);
	RUN(test_vpn_claim_pins);
	RUN(test_vpn_claim_live_count);
	RUN(test_ack_names_session);
	RUN(test_control_payload_allowed);
	RUN(test_tls_start_allowed);
	RUN(test_echo_gate);
	RUN(test_duplicate_reack);
	RUN(test_pushed_redirect_gateway);
	RUN(test_rekey_identity);
	RUN(test_rekey_identity_rawkey);
	RUN(test_soft_reset_join);
	RUN(test_soft_reset_ignored);
	RUN(test_soft_reset_again);
	RUN(test_soft_reset_releases);
	RUN(test_push_local_only);
	RUN(test_data_ciphers_parse);
	RUN(test_data_ciphers_from_peer);
	RUN(test_choose_cipher);
	RUN(test_rekey_keeps_cipher);
	RUN(test_push_cipher);
	RUN(test_control_chunk_overhead);
	return unit_done();
}

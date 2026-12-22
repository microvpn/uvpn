// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — unit tests of the config parser: <peer>, <pull> and <connection>
 * blocks, failover remotes, and the validation of mixed configurations.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#define _GNU_SOURCE

#include <pthread.h>
#include <sys/socket.h>

#include "src/config.h"
#include "src/log.h"
#include "unit.h"

#define FP_A                                                                  \
	"SHA256:57:4E:43:8A:37:34:C1:79:E0:63:0C:EB:DE:F0:56:C7:D2:AD:59:FA:" \
	"77:6B:FC:6C:72:F8:A5:49:ED:54:B6:56"
#define FP_B                                                                  \
	"11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:" \
	"11:11:11:11:11:11:11:11:11:11"

/* Our own identities and the shared tls-crypt key (paths: the parser only
 * records them) */
#define TC "tls-crypt tc.key\n"
#define RAWKEY "privkey PRIV\npubkey PUB\n"
#define X509_ID "cert node.crt\nkey node.key\n"

#define PEER_PUB(name) "<peer>\nname " name "\npubkey PUB_" name "\n</peer>\n"

static struct args A;

static int parse(const char *text)
{
	char *argv[] = { "uvpn", "--config", (char *)unit_write_file(text),
			 NULL };
	int ret;

	unit_log_reset();
	ret = parse_args(3, argv, &A);
	unlink(argv[2]);
	return ret;
}

/* Assert @text is refused, logging @why */
#define REJECT(text, why)                \
	do {                             \
		CHECK(parse(text) < 0);  \
		CHECK_LOG(why);          \
	} while (0)

static void test_peer_pubkey_remotes(void)
{
	CHECK(parse(TC RAWKEY "<peer>\n"
			      "name node-b\n"
			      "pubkey PUB_B\n"
			      "remote 192.0.2.1 1195 tcp\n"
			      "remote b.example\n"
			      "remote 2001:db8::1 udp\n"
			      "vpn-ip 10.0.0.2\n"
			      "vpn-ip fd00::2\n"
			      "</peer>\n") == 0);
	CHECK(A.peer_count == 1);

	const struct peer_id *pe = &A.peers[0];

	CHECK(!strcmp(pe->name, "node-b"));
	CHECK(!strcmp(pe->pubkey_b64, "PUB_B"));
	CHECK(!pe->has_fp);
	CHECK(pe->remote_count == 3);
	CHECK(!strcmp(pe->remotes[0].host, "192.0.2.1"));
	CHECK(pe->remotes[0].port == 1195);
	CHECK(pe->remotes[0].proto == UVPN_PROTO_TCP);
	/* port and proto left to inherit */
	CHECK(!strcmp(pe->remotes[1].host, "b.example"));
	CHECK(pe->remotes[1].port == 0);
	CHECK(pe->remotes[1].proto == UVPN_PROTO_UNSET);
	/* a proto without a port */
	CHECK(!strcmp(pe->remotes[2].host, "2001:db8::1"));
	CHECK(pe->remotes[2].port == 0);
	CHECK(pe->remotes[2].proto == UVPN_PROTO_UDP);
	CHECK(!strcmp(pe->vpn_ip4, "10.0.0.2"));
	CHECK(!strcmp(pe->vpn_ip6, "fd00::2"));
	/* a <peer> is not a server and not a bare remote */
	CHECK(A.remote_count == 0 && A.pull_count == 0);
}

static void test_peer_fingerprint_x509(void)
{
	/* X.509 mesh trusting by <peer> fingerprint: no ca needed */
	CHECK(parse(TC X509_ID "<peer>\n"
			    "name node-a\n"
			    "peer-fingerprint " FP_A "\n"
			    "remote 192.0.2.1\n"
			    "</peer>\n"
			    "<peer>\n"
			    "name node-b\n"
			    "peer-fingerprint " FP_B "\n"
			    "</peer>\n") == 0);
	CHECK(A.peer_count == 2);
	CHECK(A.peers[0].has_fp && !A.peers[0].pubkey_b64);
	CHECK(A.peers[0].fp[0] == 0x57 && A.peers[0].fp[31] == 0x56);
	CHECK(A.peers[0].remote_count == 1);
	/* the "SHA256:" prefix is optional */
	CHECK(A.peers[1].has_fp && A.peers[1].fp[0] == 0x11);
	CHECK(A.peers[1].remote_count == 0);
}

static void test_peer_mixed_identities(void)
{
	/* an X.509 node may trust a raw-key peer by its public key */
	CHECK(parse(TC X509_ID PEER_PUB("node-b")) == 0);
	/* a raw-key node may trust an X.509 peer by its fingerprint */
	CHECK(parse(TC RAWKEY "<peer>\nname node-a\npeer-fingerprint " FP_A
			      "\n</peer>\n") == 0);
}

static void test_peer_block_errors(void)
{
	const char *need = "requires a 'name' and either a 'pubkey' or a "
			   "'peer-fingerprint'";

	REJECT(TC RAWKEY "<peer>\npubkey P\n</peer>\n", need);
	REJECT(TC RAWKEY "<peer>\nname n\n</peer>\n", need);
	REJECT(TC RAWKEY "<peer>\nname n\npubkey P\npeer-fingerprint " FP_A
			 "\n</peer>\n",
	       need);
	REJECT(TC RAWKEY "<peer>\nname n\npeer-fingerprint " FP_A
			 "\npeer-fingerprint " FP_B "\n</peer>\n",
	       "bad or duplicate peer-fingerprint");
	REJECT(TC RAWKEY "<peer>\nname n\npeer-fingerprint 12:34\n</peer>\n",
	       "bad or duplicate peer-fingerprint");
	/* a byte is two digits: a lone last one is not read as 0x05 */
	REJECT(TC RAWKEY "<peer>\nname n\npeer-fingerprint "
			 "57:4E:43:8A:37:34:C1:79:E0:63:0C:EB:DE:F0:56:C7:D2:"
			 "AD:59:FA:77:6B:FC:6C:72:F8:A5:49:ED:54:B6:5\n</peer>\n",
	       "bad or duplicate peer-fingerprint");
	REJECT(TC RAWKEY "<peer>\nname n\npubkey P\nremote\n</peer>\n",
	       "'remote' needs a host");
	REJECT(TC RAWKEY "<peer>\nname n\npubkey P\nremote h 1 sctp\n</peer>\n",
	       "unknown proto 'sctp'");
	{
		char conf[1024];
		size_t n = snprintf(conf, sizeof(conf),
				    TC RAWKEY "<peer>\nname n\npubkey P\n");

		for (int i = 0; i <= MAX_ALTS; i++)
			n += snprintf(conf + n, sizeof(conf) - n,
				      "remote h%d\n", i);
		snprintf(conf + n, sizeof(conf) - n, "</peer>\n");
		REJECT(conf, "<peer>: too many remotes (max 16)");
	}
	REJECT(TC RAWKEY "<peer>\nname n\npubkey P\nvpn-ip 10.0.0.1\n"
			 "vpn-ip 10.0.0.2\n</peer>\n",
	       "bad or duplicate vpn-ip");
	REJECT(TC RAWKEY "<peer>\nname n\npubkey P\nvpn-ip nope\n</peer>\n",
	       "bad or duplicate vpn-ip");
	REJECT(TC RAWKEY "<peer>\nname n\npubkey P\nproto tcp\n</peer>\n",
	       "<peer>: unknown directive 'proto'");
}

static void test_peer_names(void)
{
	char conf[1024];
	char name[80];

	REJECT(TC RAWKEY "<peer>\nname node b\npubkey P\n</peer>\n",
	       "must be 1-63 characters without spaces");
	REJECT(TC RAWKEY PEER_PUB("node-b") PEER_PUB("node-b"),
	       "duplicate <peer> name 'node-b'");

	/* 63 characters is the longest a session identity holds */
	memset(name, 'n', 63);
	name[63] = '\0';
	snprintf(conf, sizeof(conf), TC RAWKEY "<peer>\nname %s\npubkey P\n"
					       "</peer>\n",
		 name);
	CHECK(parse(conf) == 0);
	strcat(name, "n");
	snprintf(conf, sizeof(conf), TC RAWKEY "<peer>\nname %s\npubkey P\n"
					       "</peer>\n",
		 name);
	REJECT(conf, "must be 1-63 characters without spaces");
}

static void test_mesh_identity_required(void)
{
	/* <peer>s, but nothing to present to them */
	REJECT(TC PEER_PUB("node-b"),
	       "<peer> blocks need privkey/pubkey or cert/key");
	REJECT(TC "cert node.crt\n" PEER_PUB("node-b"),
	       "<peer> blocks need privkey/pubkey or cert/key");
	/* our pubkey is derived, so it may be left out */
	CHECK(parse(TC "privkey PRIV\n" PEER_PUB("node-b")) == 0);
	CHECK(A.privkey_b64 && !A.pubkey_b64);
	config_release(&A);
	/* a raw key waiting for its first <peer> */
	CHECK(parse(TC RAWKEY X509_ID "ca c\nremote h\n") == 0);
	CHECK_LOG("privkey without a <peer>");
	config_release(&A);
	REJECT(RAWKEY PEER_PUB("node-b"), "tls-crypt is required");
	/* a server with nothing to verify it by: <peer>s do not count */
	REJECT(TC X509_ID "remote 192.0.2.1\n",
	       "one of ca or peer-fingerprint is required for the server");
	REJECT(TC X509_ID "remote 192.0.2.1\n" PEER_PUB("node-b"),
	       "one of ca or peer-fingerprint is required for the server");
	REJECT(TC RAWKEY "ca c\nremote 192.0.2.1\n" PEER_PUB("node-b"),
	       "cert and key are required for the server");
	CHECK(parse(TC X509_ID "ca ca.crt\nremote 192.0.2.1\n") == 0);
	CHECK(parse(TC X509_ID "peer-fingerprint " FP_A "\nremote 192.0.2.1\n") ==
	      0);
}

static void test_pull_blocks(void)
{
	CHECK(parse(TC "<pull>\n"
		       "name s1\n"
		       "remote 192.0.2.1 1194 udp\n"
		       "remote 192.0.2.2 443 tcp\n"
		       "cert s1.crt\nkey s1.key\nca s1-ca.crt\n"
		       "</pull>\n"
		       "<pull>\n"
		       "proto tcp\n"
		       "remote 198.51.100.1\n"
		       "cert s2.crt\nkey s2.key\n"
		       "peer-fingerprint " FP_A "\n"
		       "</pull>\n") == 0);
	CHECK(A.pull_count == 2 && A.connection_count == 0);
	CHECK(!strcmp(A.pulls[0].name, "s1"));
	CHECK(A.pulls[0].remote_count == 2);
	CHECK(A.pulls[0].remotes[1].port == 443);
	CHECK(A.pulls[0].remotes[1].proto == UVPN_PROTO_TCP);
	CHECK(!strcmp(A.pulls[0].ca_file, "s1-ca.crt"));
	CHECK(!A.pulls[1].name);
	CHECK(A.pulls[1].proto == UVPN_PROTO_TCP);
	CHECK(A.pulls[1].fp_count == 1);
}

static void test_pull_errors(void)
{
	REJECT(TC X509_ID "ca c\n<pull>\nname s\n</pull>\n",
	       "<pull> requires a 'remote'");
	REJECT(TC X509_ID "ca c\n<pull>\nname s 1\nremote h\n</pull>\n",
	       "must be 1-63 characters without spaces");
	REJECT(TC X509_ID "ca c\n<pull>\nname s\nremote h\n</pull>\n"
		       "<pull>\nname s\nremote h2\n</pull>\n",
	       "duplicate <pull> name 's'");
	REJECT(TC X509_ID "ca c\n<pull>\nremote h\npubkey P\n</pull>\n",
	       "<pull>: unknown directive 'pubkey'");
	/* 'name' is a <pull> directive only */
	REJECT(TC X509_ID "ca c\n<connection>\nname s\nremote h\n</connection>\n",
	       "<connection>: unknown directive 'name'");
}

static void test_wire_filter(void)
{
	CHECK(parse(TC X509_ID "ca c\n"
			       "wire-plugin /usr/lib/uvpn/a.so\n"
			       "wire-plugin /usr/lib/uvpn/b.so\n"
			       "wire-filter xor 0a0b --extra\n"
			       "<pull>\nremote h1\nwire-filter none\n</pull>\n"
			       "<pull>\nremote h2\nwire-filter pad  16\n</pull>\n"
			       "<pull>\nremote h3\n</pull>\n") == 0);
	CHECK(A.wire_plugin_count == 2);
	CHECK(!strcmp(A.wire_plugins[1], "/usr/lib/uvpn/b.so"));
	CHECK(!strcmp(A.wire.name, "xor") && A.wire.argc == 2);
	/* in a file, an argument may start with "--" */
	CHECK(!strcmp(A.wire.argv[0], "0a0b") &&
	      !strcmp(A.wire.argv[1], "--extra") && !A.wire.argv[2]);
	CHECK(!strcmp(A.pulls[0].wire.name, "none") && !A.pulls[0].wire.argc);
	CHECK(!strcmp(A.pulls[1].wire.name, "pad") &&
	      A.pulls[1].wire.argc == 1 && !strcmp(A.pulls[1].wire.argv[0], "16") &&
	      !A.pulls[1].wire.argv[1]);
	/* the global one */
	CHECK(!A.pulls[2].wire.name);
}

static void test_wire_filter_cli(void)
{
	char *argv[] = { "uvpn",   "--wire-filter", "xor",   "01",   "--remote",
			 "h",	   "--tls-crypt",   "tc",    "--cert", "c",
			 "--key", "k",		    "--ca", "c",      NULL };

	/* its arguments end at the next option */
	unit_log_reset();
	CHECK(parse_args(14, argv, &A) == 0);
	CHECK(!strcmp(A.wire.name, "xor") && A.wire.argc == 1);
	CHECK(!strcmp(A.wire.argv[0], "01"));
	CHECK(A.remote_count == 1);
}

static void test_wire_filter_errors(void)
{
	REJECT(TC RAWKEY "<peer>\nname b\npubkey P\nwire-filter xor 01\n</peer>\n",
	       "<peer>: no wire-filter here");
	REJECT(TC "wire-filter xor 01\nwire-filter xor 02\n",
	       "duplicate wire-filter");
	REJECT(TC "wire-filter\n", "wire-filter needs a name");
	REJECT(TC "wire-filter none\n", "wire-filter none is for a <pull>");
	REJECT(TC "wire-filter a 1 2 3 4 5 6 7\n",
	       "wire-filter takes at most 6 arguments");
	REJECT(TC X509_ID "ca c\n<pull>\nremote h\nwire-filter a 1 2 3 4 5 6 7\n</pull>\n",
	       "<pull>: wire-filter needs a name and at most 6 arguments");
	REJECT(TC X509_ID "ca c\n<pull>\nremote h\nwire-filter none 1\n</pull>\n",
	       "<pull>: wire-filter none takes no arguments");
	REJECT(TC X509_ID "ca c\n<pull>\nremote h\nwire-filter a\nwire-filter b\n</pull>\n",
	       "<pull>: duplicate wire-filter");
	/* the server of <connection> blocks takes the global one */
	REJECT(TC X509_ID "ca c\n<connection>\nremote h\nwire-filter a\n</connection>\n",
	       "<connection>: unknown directive 'wire-filter'");
	REJECT(TC "wire-plugin a\nwire-plugin b\nwire-plugin c\n"
		  "wire-plugin d\nwire-plugin e\nwire-plugin f\n"
		  "wire-plugin g\nwire-plugin h\nwire-plugin i\n",
	       "too many wire-plugins");
}

/* A stock config's plugin is not a wire plugin: skipped, as before */
static void test_stock_plugin(void)
{
	CHECK(parse(TC X509_ID "ca c\nremote h\n"
			       "plugin /usr/lib/openvpn/auth-pam.so login\n") ==
	      0);
	CHECK_LOG("ignoring unsupported option 'plugin'");
	CHECK(!A.wire_plugin_count);
}

/* A profile from the helper loads no code */
static void test_wire_filter_helper(void)
{
	char text[] = "wire-plugin /usr/lib/uvpn/a.so\n";

	memset(&A, 0, sizeof(A));
	unit_log_reset();
	CHECK(config_load_helper_text(text, &A) < 0);
	CHECK_LOG("'wire-plugin FILE' is not allowed in a profile from the helper");
}

#define V2_KEY                                                 \
	"-----BEGIN OpenVPN tls-crypt-v2 client key-----\nAAAA\n" \
	"-----END OpenVPN tls-crypt-v2 client key-----\n"

/* tls-crypt-v2: a client key for the servers; mesh peers keep tls-crypt */
static void test_tls_crypt_v2(void)
{
	CHECK(parse("tls-crypt-v2 c.key\n" X509_ID "ca c\nremote h\n") == 0);
	CHECK(!strcmp(A.tls_crypt_v2_file, "c.key"));
	CHECK(parse("<tls-crypt-v2>\n" V2_KEY "</tls-crypt-v2>\n" X509_ID
		    "ca c\nremote h\n") == 0);
	CHECK(A.tls_crypt_v2_inline != NULL);
	REJECT("<tls-crypt-v2>\nc.key\n</tls-crypt-v2>\n" X509_ID
	       "ca c\nremote h\n",
	       "<tls-crypt-v2> holds no client key");
	/* with only a v2 key, nothing secures the mesh */
	REJECT("tls-crypt-v2 c.key\n" X509_ID "ca c\nremote h\n"
	       "<peer>\nname n\npeer-fingerprint " FP_A "\n</peer>\n",
	       "tls-crypt-v2 is for servers only");
	CHECK(parse(TC "tls-crypt-v2 c.key\n" X509_ID "ca c\nremote h\n"
		    "<peer>\nname n\npeer-fingerprint " FP_A "\n</peer>\n") ==
	      0);
	/* a <pull> block's own */
	CHECK(parse(TC X509_ID "ca c\n<pull>\nremote h\ntls-crypt-v2 s.key\n"
		    "</pull>\n") == 0);
	CHECK(!strcmp(A.pulls[0].tls_crypt_v2, "s.key"));
	REJECT(TC X509_ID "ca c\n<pull>\nremote h\ntls-crypt t.key\n"
	       "tls-crypt-v2 s.key\n</pull>\n",
	       "<pull>: use either tls-crypt or tls-crypt-v2");
	REJECT(X509_ID "ca c\nremote h\n",
	       "tls-crypt is required");
}

/* a <peer>'s own tls-crypt-v2 key, with our server key to learn its */
static void test_peer_tls_crypt_v2(void)
{
	CHECK(parse(RAWKEY "tls-crypt-v2-server s.key\n<peer>\nname n\n"
			   "pubkey PUB_n\ntls-crypt-v2 n.key\n</peer>\n") == 0);
	CHECK(!strcmp(A.tls_crypt_v2_server_file, "s.key"));
	CHECK(!strcmp(A.peers[0].tls_crypt_v2_file, "n.key"));
	CHECK(parse(RAWKEY "<tls-crypt-v2-server>\n"
			   "-----BEGIN OpenVPN tls-crypt-v2 server key-----\n"
			   "AAAA\n-----END OpenVPN tls-crypt-v2 server key-----\n"
			   "</tls-crypt-v2-server>\n<peer>\nname n\n"
			   "pubkey PUB_n\n<tls-crypt-v2>\n" V2_KEY
			   "</tls-crypt-v2>\n</peer>\n") == 0);
	CHECK(A.tls_crypt_v2_server_inline && A.peers[0].tls_crypt_v2_inline);
	REJECT(RAWKEY "<peer>\nname n\npubkey PUB_n\ntls-crypt-v2 n.key\n"
		      "</peer>\n",
	       "<peer> n: tls-crypt-v2 needs our tls-crypt-v2-server key");
	REJECT(RAWKEY "tls-crypt-v2-server s.key\n<peer>\nname n\n"
		      "pubkey PUB_n\ntls-crypt t.key\ntls-crypt-v2 n.key\n"
		      "</peer>\n",
	       "<peer> n: use either tls-crypt or tls-crypt-v2");
	REJECT(RAWKEY "tls-crypt-v2-server s.key\n<peer>\nname n\n"
		      "pubkey PUB_n\ntls-crypt-v2 a\ntls-crypt-v2 b\n</peer>\n",
	       "bad or duplicate tls-crypt-v2");
	REJECT(RAWKEY "<tls-crypt-v2-server>\ns.key\n</tls-crypt-v2-server>\n",
	       "<tls-crypt-v2-server> holds no server key");
}

/* a <pull> block's tls-crypt or tls-crypt-v2 key, given inline */
static void test_pull_inline_tls_crypt(void)
{
	CHECK(parse(TC X509_ID "ca c\n<pull>\nremote h\n<tls-crypt>\nKEY\n"
		    "</tls-crypt>\n</pull>\n") == 0);
	CHECK(!strcmp(A.pulls[0].tls_crypt_inline, "KEY\n"));
	CHECK(parse(TC X509_ID "ca c\n<pull>\nremote h\n<tls-crypt-v2>\n"
		    V2_KEY "</tls-crypt-v2>\n</pull>\n") == 0);
	CHECK(A.pulls[0].tls_crypt_v2_inline != NULL);
	REJECT(TC X509_ID "ca c\n<pull>\nremote h\n<tls-crypt-v2>\nKEY\n"
	       "</tls-crypt-v2>\n</pull>\n",
	       "<pull>: <tls-crypt-v2> holds no client key");
	REJECT(TC X509_ID "ca c\n<pull>\nremote h\n<tls-crypt>\nKEY\n"
	       "</tls-crypt>\n<tls-crypt-v2>\n" V2_KEY "</tls-crypt-v2>\n"
	       "</pull>\n",
	       "<pull>: use either tls-crypt or tls-crypt-v2");
	/* a <connection> holds addresses only */
	REJECT(TC X509_ID "ca c\n<connection>\nremote h\n<tls-crypt>\nKEY\n"
	       "</tls-crypt>\n</connection>\n",
	       "<connection> holds only 'remote' and 'proto'");
}

static void test_tls_groups(void)
{
	CHECK(parse(TC X509_ID "ca c\ntls-groups X25519MLKEM768\nremote h\n"
		    "<pull>\nremote h2\ntls-groups X25519MLKEM768:X25519\n"
		    "</pull>\n") == 0);
	CHECK(!strcmp(A.tls_groups, "X25519MLKEM768"));
	CHECK(!strcmp(A.pulls[0].tls_groups, "X25519MLKEM768:X25519"));
	REJECT(TC RAWKEY "<peer>\nname n\npubkey P\ntls-groups X25519\n"
	       "</peer>\n",
	       "unknown directive 'tls-groups'");
}

/* a config written on Windows: CRLF line ends, inline blocks included */
static void test_crlf_config(void)
{
	CHECK(parse("tls-crypt tc.key\r\ncert node.crt\r\nkey node.key\r\n"
		    "ca c\r\n<pull>\r\nname s1\r\nremote h 1194\r\n"
		    "<auth-user-pass>\r\nu\r\np\r\n</auth-user-pass>\r\n"
		    "</pull>\r\n") == 0);
	CHECK(!strcmp(A.tls_crypt_file, "tc.key"));
	CHECK(!strcmp(A.pulls[0].name, "s1"));
	CHECK(A.pulls[0].remotes[0].port == 1194);
	CHECK(!strcmp(A.pulls[0].auth_user_pass_inline, "u\np\n"));
}

/* a block ends only at a line that is its closing tag: the rest of that
 * line is never read as an option */
static void test_inline_block_end(void)
{
	REJECT(TC X509_ID "ca c\nremote h\n<auth-user-pass>\nu\np\n"
	       "</auth-user-pass> config evil.conf\n",
	       "text after </auth-user-pass>");
	REJECT(TC X509_ID "ca c\n<pull>\nremote h\n<auth-user-pass>\nu\np\n"
	       "</auth-user-pass> remote-random\n</pull>\n",
	       "<pull>: text after </auth-user-pass>");
	/* blanks around the tag are fine; a tag inside a line is content */
	CHECK(parse(TC X509_ID "ca c\nremote h\n<auth-user-pass>\nu\n"
		    "p</auth-user-pass>x\n  </auth-user-pass>  \n") == 0);
	CHECK(!strcmp(A.auth_user_pass_inline,
		      "u\np</auth-user-pass>x\n"));
}

/* Nobody to connect to: stand-by, with one warning, until a reload adds
 * someone */
static void test_standby(void)
{
	static const char *const cfgs[] = {
		TC X509_ID "ca c\n",
		TC RAWKEY "ifconfig 10.0.0.1 255.255.255.0\n",
		"dev tun0\n",
	};

	for (size_t i = 0; i < sizeof(cfgs) / sizeof(cfgs[0]); i++) {
		CHECK(parse(cfgs[i]) == 0);
		CHECK_LOG("nothing to connect to: waiting for a reload");
		CHECK(!unit_log_has("privkey without a <peer>"));
		CHECK(A.peer_count == 0 && A.pull_count == 0);
		config_release(&A);
	}
	/* an empty <peer> is malformed, not "nobody" */
	REJECT(TC RAWKEY "<peer>\n</peer>\n", "<peer> requires a 'name'");
	/* a reload re-reads the file: one with nothing uvpn knows, empty or
	 * unrelated, cannot hold a node in stand-by */
	REJECT("", "no option uvpn knows in the config");
	REJECT("hello world\n# a comment\n", "no option uvpn knows in the config");

	/* no config file at all: nothing a reload could add to */
	char *bare[] = { "uvpn", NULL };
	char *cli[] = { "uvpn", "--dev", "tun0", NULL };

	unit_log_reset();
	CHECK(parse_args(1, bare, &A) < 0);
	CHECK_LOG("or a --config a reload can add them to");
	config_release(&A);
	unit_log_reset();
	CHECK(parse_args(3, cli, &A) < 0);
	CHECK_LOG("or a --config a reload can add them to");
	config_release(&A);
}

static void test_pull_directive_gone(void)
{
	/* a stock client config's 'client' or 'pull' is not needed: a bare
	 * remote is a server */
	CHECK(parse(TC X509_ID "ca c\nclient\npull\nremote h\n") == 0);
	CHECK_LOG("ignoring unsupported option 'client'");
	CHECK_LOG("ignoring unsupported option 'pull'");

	/* and a typo on the command line */
	char *argv[] = { "uvpn", "--pull", NULL };

	unit_log_reset();
	CHECK(parse_args(2, argv, &A) < 0);
	CHECK_LOG("unknown option: --pull");
}

static void test_server_remotes(void)
{
	char conf[2048];
	size_t n;

	CHECK(parse(TC X509_ID "ca c\nremote-random\nremote h1\n"
			       "remote h2 443 tcp\n") == 0);
	CHECK(A.remote_random && A.remote_count == 2);
	CHECK(A.remotes[1].port == 443 && A.remotes[1].proto == UVPN_PROTO_TCP);

	/* up to MAX_ALTS failover remotes, bare or in <connection>s */
	n = snprintf(conf, sizeof(conf), TC X509_ID "ca c\n");
	for (int i = 0; i < MAX_ALTS; i++)
		n += snprintf(conf + n, sizeof(conf) - n, "remote h%d\n", i);
	CHECK(parse(conf) == 0);
	snprintf(conf + n, sizeof(conf) - n, "remote extra\n");
	REJECT(conf, "too many remotes (max 16)");

	n = snprintf(conf, sizeof(conf), TC X509_ID "ca c\n");
	for (int i = 0; i < MAX_ALTS / 2; i++)
		n += snprintf(conf + n, sizeof(conf) - n,
			      "<connection>\nremote a%d\nremote b%d\n"
			      "</connection>\n",
			      i, i);
	CHECK(parse(conf) == 0);
	snprintf(conf + n, sizeof(conf) - n,
		 "<connection>\nremote c\n</connection>\n");
	REJECT(conf, "too many remotes for the server (max 16)");

	n = snprintf(conf, sizeof(conf), TC X509_ID "ca c\n");
	for (int i = 0; i <= MAX_ALTS; i++)
		n += snprintf(conf + n, sizeof(conf) - n,
			      "<connection>\nremote a%d\n</connection>\n", i);
	REJECT(conf, "too many <connection> blocks (max 16)");

	/* and on the command line */
	char *argv[] = { "uvpn", "--remote-random", "--config",
			 (char *)unit_write_file(TC X509_ID "ca c\nremote h\n"),
			 NULL };

	unit_log_reset();
	CHECK(parse_args(4, argv, &A) == 0 && A.remote_random);
	unlink(argv[3]);

	/* <pull> takes remote-random too */
	CHECK(parse(TC X509_ID "ca c\n<pull>\nremote h1\nremote h2\n"
			       "remote-random\n</pull>\n") == 0);
	CHECK(A.pulls[0].remote_random && !A.remote_random);
}

static void test_connection_no_credentials(void)
{
	const char *why = "<connection> holds only 'remote' and 'proto'";

	REJECT(TC X509_ID "ca c\n<connection>\nremote h\ncert x.crt\n"
			  "</connection>\n",
	       why);
	REJECT(TC X509_ID "ca c\n<connection>\nremote h\nca x\n"
			  "</connection>\n",
	       why);
	REJECT(TC X509_ID "ca c\n<connection>\nremote h\ntls-crypt k\n"
			  "</connection>\n",
	       why);
	REJECT(TC X509_ID "ca c\n<connection>\nremote h\npeer-fingerprint " FP_A
			  "\n</connection>\n",
	       why);
	REJECT(TC X509_ID "ca c\n<connection>\nremote h\nauth-user-pass a\n"
			  "</connection>\n",
	       why);
	REJECT(TC X509_ID "ca c\n<connection>\nremote h\n<key>\nK\n</key>\n"
			  "</connection>\n",
	       why);
	REJECT(TC X509_ID "ca c\n<connection>\nremote h\nremote-random\n"
			  "</connection>\n",
	       "<connection>: unknown directive 'remote-random'");
}

/* The config buffer holding @text, found from the inline <ca> that opens it */
#define CA_HEAD "<ca>\nCA\n</ca>\n"

static bool buf_has(const char *text, const char *needle)
{
	const char *base;

	if (!A.ca_inline)
		return false;
	base = A.ca_inline - strlen("<ca>\n");
	return memmem(base, strlen(text), needle, strlen(needle)) != NULL;
}

static void test_refused_block_wiped(void)
{
	/* a refused block is erased whole, credentials pointed to or not */
	static const char *const refused[][2] = {
		{ CA_HEAD TC X509_ID "<connection>\nremote h\n"
		  "<auth-user-pass>\nuser\nsecret\n</auth-user-pass>\n"
		  "</connection>\n",
		  "<connection> holds only" },
		{ CA_HEAD TC X509_ID "<pull>\nremote h\nbogus\n"
		  "<auth-user-pass>\nuser\nsecret\n</auth-user-pass>\n"
		  "</pull>\n",
		  "<pull>: unknown directive 'bogus'" },
		{ CA_HEAD TC X509_ID "<pull>\nremote h\n"
		  "<auth-user-pass>\nuser\nsecret\n</auth-user-pass>\n"
		  "<auth-user-pass>\nuser\nsecret\n</auth-user-pass>\n"
		  "</pull>\n",
		  "<pull>: duplicate <auth-user-pass> block" },
	};
	char conf[4096];
	int n;

	for (size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
		REJECT(refused[i][0], refused[i][1]);
		CHECK(!buf_has(refused[i][0], "secret"));
		CHECK(buf_has(refused[i][0], "CA"));
	}

	/* one block too many: refused before it is even looked at */
	n = snprintf(conf, sizeof(conf), CA_HEAD TC X509_ID);
	for (int i = 0; i <= MAX_REMOTES; i++)
		n += snprintf(conf + n, sizeof(conf) - n,
			      "<pull>\nremote a%d\n"
			      "<auth-user-pass>\nu\nsecret%d\n</auth-user-pass>\n"
			      "</pull>\n", i, i);
	REJECT(conf, "too many <pull> blocks");
	CHECK(!buf_has(conf, "secret16"));

	/* an accepted block's credentials are wiped once used */
	const char *ok = CA_HEAD TC X509_ID "<pull>\nremote h\n"
			 "<auth-user-pass>\nuser\nsecret\n</auth-user-pass>\n"
			 "</pull>\n";

	CHECK(parse(ok) == 0 && buf_has(ok, "secret"));
	config_wipe_inline_creds(&A);
	CHECK(!A.pulls[0].auth_user_pass_inline && !buf_has(ok, "secret"));
}

static void test_old_mesh_config_hint(void)
{
	/* a static address with only a server: likely a mesh config of
	 * old, where 'remote' meant a peer */
	CHECK(parse(TC X509_ID "ca c\nifconfig 10.0.0.1\nremote h\n") == 0);
	CHECK_LOG("'remote' is a server to pull from; declare mesh peers");
	CHECK(parse(TC X509_ID "ca c\nremote h\n") == 0);
	CHECK(!unit_log_has("declare mesh peers"));
	CHECK(parse(TC X509_ID "ca c\nifconfig 10.0.0.1\nremote h\n"
			       PEER_PUB("node-b")) == 0);
	CHECK(!unit_log_has("declare mesh peers"));
}

static void test_pull_remote_cert_tls(void)
{
	CHECK(parse(TC X509_ID "ca c\n<pull>\nremote h\n"
			       "remote-cert-tls server\n</pull>\n"
			       "<pull>\nremote h2\n</pull>\n") == 0);
	CHECK(A.pulls[0].remote_cert_tls && !A.pulls[1].remote_cert_tls);
	CHECK(!A.remote_cert_tls_server);
	REJECT(TC X509_ID "ca c\n<pull>\nremote h\nremote-cert-tls client\n"
			  "</pull>\n",
	       "<pull>: remote-cert-tls client: only 'server' is supported");
	/* a mesh peer has no such thing */
	REJECT(TC RAWKEY "<peer>\nname n\npubkey P\nremote-cert-tls server\n"
			 "</peer>\n",
	       "<peer>: unknown directive 'remote-cert-tls'");
}

static void test_ifconfig_addresses(void)
{
	/* a stock /bits suffix goes: each peer is routed */
	CHECK(parse(TC X509_ID "ca c\nifconfig 10.0.0.1\n"
			       "ifconfig-ipv6 fd00::1/64 fd00::2/64\nremote h\n") == 0);
	CHECK(!strcmp(A.local_vpn4, "10.0.0.1"));
	CHECK(!strcmp(A.local_vpn6, "fd00::1"));
	CHECK(!strcmp(A.peer_vpn6, "fd00::2"));
	REJECT(TC X509_ID "ca c\nifconfig 10.0.0.256\nremote h\n",
	       "ifconfig: invalid IPv4 address '10.0.0.256'");
	REJECT(TC X509_ID "ca c\nifconfig 10.0.0.0/24\nremote h\n",
	       "ifconfig: invalid IPv4 address '10.0.0.0/24'");
	REJECT(TC X509_ID "ca c\nifconfig-ipv6 10.0.0.1\nremote h\n",
	       "ifconfig-ipv6: invalid IPv6 address '10.0.0.1'");
}

static void test_config_release(void)
{
	char inc[64], conf[2048];
	size_t n = 0;

	CHECK(parse(TC X509_ID "ca c\nremote h\n") == 0);
	CHECK(A.files.count == 1 && A.files.file[0].data);
	CHECK(A.files.file[0].len == strlen(TC X509_ID "ca c\nremote h\n") + 1);
	config_release(&A);
	CHECK(A.files.count == 0 && !A.files.file[0].data);
	config_release(&A); /* twice is harmless */

	/* every file read is recorded, up to a cap */
	snprintf(inc, sizeof(inc), "%s", unit_write_file("verb 3\n"));
	n += snprintf(conf + n, sizeof(conf) - n, TC X509_ID "ca c\nremote h\n");
	for (int i = 0; i < MAX_CONFIG_FILES - 1; i++)
		n += snprintf(conf + n, sizeof(conf) - n, "config %s\n", inc);
	CHECK(parse(conf) == 0 && A.files.count == MAX_CONFIG_FILES);
	config_release(&A);
	snprintf(conf + n, sizeof(conf) - n, "config %s\n", inc);
	REJECT(conf, "too many config files (max 16)");
	/* those read before the refusal are still there to release */
	CHECK(A.files.count == MAX_CONFIG_FILES);
	config_release(&A);
	unlink(inc);
}

static void *log_other_thread(void *arg)
{
	(void)arg;
	logmsg("from another thread\n");
	return NULL;
}

static void test_log_capture(void)
{
	char buf[64];
	pthread_t t;

	unit_log_reset();
	log_capture(buf, sizeof(buf));
	logmsg("one %d\n", 1);
	plogmsg("peer", "two\n");
	CHECK(pthread_create(&t, NULL, log_other_thread, NULL) == 0);
	pthread_join(t, NULL);
	log_capture(NULL, 0);
	CHECK(!strcmp(buf, "one 1\npeer: two\n"));
	/* the other thread logged as usual, and so does this one now */
	CHECK_LOG("from another thread");
	logmsg("three\n");
	CHECK_LOG("three");
	CHECK(!strstr(buf, "three"));

	/* truncated, never overrun */
	char small[8];

	memset(small, 'x', sizeof(small));
	log_capture(small, 6);
	logmsg("0123456789\n");
	logmsg("more\n");
	log_capture(NULL, 0);
	CHECK(!strcmp(small, "01234") && small[6] == 'x');

	/* a peer prefix longer than the buffer */
	char big[32];
	bool intact = true;

	memset(big, 'x', sizeof(big));
	log_capture(big, 6);
	plogmsg("a-long-peer-name", "msg\n");
	log_capture(NULL, 0);
	for (size_t i = 6; i < sizeof(big); i++)
		intact = intact && big[i] == 'x';
	CHECK(intact && !strcmp(big, "a-lon"));
}

static void test_auth_needs_server(void)
{
	/* a mesh-only node never sends credentials */
	CHECK(parse(TC RAWKEY "auth-user-pass a.txt\n" PEER_PUB("node-b")) ==
	      0);
	CHECK_LOG("auth-user-pass without a server ignored");
	CHECK(!A.auth_user_pass_file);

	char *argv[] = { "uvpn", "--auth-user-pass", "a.txt", "--config",
			 NULL, NULL };

	argv[4] = (char *)unit_write_file(TC RAWKEY PEER_PUB("node-b"));
	unit_log_reset();
	CHECK(parse_args(5, argv, &A) < 0);
	CHECK_LOG("--auth-user-pass requires a server");
	unlink(argv[4]);

	CHECK(parse(TC X509_ID "ca c\nauth-user-pass a.txt\nremote h\n") ==
	      0);
	CHECK(A.auth_user_pass_file);

	/* bare on the command line: the option after it is not its file */
	char *bare[] = { "uvpn", "--auth-user-pass", "--config", NULL, NULL };

	bare[3] = (char *)unit_write_file(TC X509_ID "ca c\nremote h\n");
	CHECK(parse_args(4, bare, &A) == 0);
	CHECK(!A.auth_user_pass_file && A.remote_count == 1);
	unlink(bare[3]);

	/* a <pull> never takes the global credentials: with no main server
	 * they are dropped, the block's own kept */
	unit_log_reset();
	CHECK(parse(TC X509_ID "ca c\n<auth-user-pass>\nu\np\n"
			       "</auth-user-pass>\n<pull>\nremote h\n"
			       "<auth-user-pass>\nv\nq\n</auth-user-pass>\n"
			       "</pull>\n") == 0);
	CHECK_LOG("global auth-user-pass ignored");
	CHECK(!A.auth_user_pass_inline && A.pulls[0].auth_user_pass_inline);

	argv[4] = (char *)unit_write_file(TC X509_ID
					  "ca c\n<pull>\nremote h\n</pull>\n");
	unit_log_reset();
	CHECK(parse_args(5, argv, &A) < 0);
	CHECK_LOG("--auth-user-pass requires a server");
	unlink(argv[4]);
}

static void test_connection_alternatives(void)
{
	CHECK(parse(TC X509_ID "ca c\n<connection>\n"
			    "proto tcp\n"
			    "remote 192.0.2.1\n"
			    "remote 192.0.2.2 1195 udp\n"
			    "</connection>\n") == 0);
	CHECK(A.connection_count == 1);
	CHECK(A.connections[0].proto == UVPN_PROTO_TCP);
	CHECK(A.connections[0].remote_count == 2);
	CHECK(A.connections[0].remotes[0].proto == UVPN_PROTO_UNSET);
	CHECK(A.connections[0].remotes[1].proto == UVPN_PROTO_UDP);
	REJECT(TC X509_ID "ca c\nremote h\n<connection>\nremote h2\n"
		       "</connection>\n",
	       "bare 'remote' and <connection> blocks cannot be combined");
}

static void test_servers_and_mesh_together(void)
{
	/* a raw-key mesh next to X.509 servers: each block keeps its role */
	CHECK(parse(TC RAWKEY X509_ID "ca ca.crt\n"
				   "<pull>\nname office\nremote 192.0.2.1\n"
				   "</pull>\n"
				   "<peer>\nname node-b\npubkey PUB_B\n"
				   "remote 192.0.2.7\n</peer>\n"
				   "<peer>\nname node-c\npeer-fingerprint " FP_A
				   "\n</peer>\n") == 0);
	CHECK(A.pull_count == 1 && A.peer_count == 2);
	CHECK(A.privkey_b64 && A.cert_file && A.ca_file);
	CHECK(A.remote_count == 0 && A.connection_count == 0);
}

static void test_peer_tls_crypt_required(void)
{
	/* a <peer> without its own key uses the global one: an X.509 node
	 * needs it too, even with servers bringing their own */
	REJECT(X509_ID PEER_PUB("node-b"),
	       "<peer> node-b: tls-crypt is required, its own or a global one");
	REJECT(X509_ID "<pull>\nremote h\nca c\ntls-crypt s.key\n</pull>\n"
		       PEER_PUB("node-b"),
	       "<peer> node-b: tls-crypt is required");
	CHECK(parse(X509_ID "<pull>\nremote h\nca c\ntls-crypt s.key\n"
			    "</pull>\n") == 0);
	/* a tls-crypt-v2 key is the servers' alone */
	REJECT(X509_ID "tls-crypt-v2 s.key\n" PEER_PUB("node-b"),
	       "(tls-crypt-v2 is for servers only)");
	/* the first <peer> lacking any key is named */
	REJECT(RAWKEY "<peer>\nname b\npubkey P\ntls-crypt b.key\n</peer>\n"
		      PEER_PUB("node-c"),
	       "<peer> node-c: tls-crypt is required");
}

static void test_peer_own_tls_crypt(void)
{
	/* every <peer> with its own key: no global one needed, and a
	 * tls-crypt-v2 one still serves the servers */
	CHECK(parse(RAWKEY "<peer>\nname b\npubkey P\ntls-crypt b.key\n"
			   "</peer>\n"
			   "<peer>\nname c\npubkey Q\n<tls-crypt>\r\nPEM\r\n"
			   "</tls-crypt>\r\nremote h\n</peer>\n") == 0);
	CHECK(A.peer_count == 2);
	CHECK(!strcmp(A.peers[0].tls_crypt_file, "b.key"));
	CHECK(!A.peers[0].tls_crypt_inline);
	CHECK(!A.peers[1].tls_crypt_file);
	CHECK(!strncmp(A.peers[1].tls_crypt_inline, "PEM", 3));
	/* the block does not end the <peer>: what follows still counts */
	CHECK(A.peers[1].remote_count == 1);
	CHECK(!A.tls_crypt_file && !A.tls_crypt_inline);
	CHECK(parse(X509_ID "tls-crypt-v2 s.key\nca c\nremote h\n"
			    "<peer>\nname b\npubkey P\ntls-crypt b.key\n"
			    "</peer>\n") == 0);
	/* with a global key, a <peer> may still bring its own */
	CHECK(parse(TC RAWKEY "<peer>\nname b\npubkey P\ntls-crypt QUJD\n"
			      "</peer>\n" PEER_PUB("node-c")) == 0);
	CHECK(!strcmp(A.peers[0].tls_crypt_file, "QUJD"));
	CHECK(!A.peers[1].tls_crypt_file && !A.peers[1].tls_crypt_inline);
	/* the block may close the <peer> body */
	CHECK(parse(TC RAWKEY "<peer>\nname b\npubkey P\n<tls-crypt>\nK\n"
			      "</tls-crypt>\n</peer>\n") == 0);
	CHECK(!strcmp(A.peers[0].tls_crypt_inline, "K\n"));
}

static void test_peer_same_identity(void)
{
	/* two <peer>s for one identity: the first would always match, so
	 * the second's tls-crypt key could never be used */
	REJECT(TC RAWKEY "<peer>\nname b\npubkey P\n</peer>\n"
			 "<peer>\nname c\npubkey P\ntls-crypt c.key\n</peer>\n",
	       "<peer> b and c: the same identity");
	REJECT(TC X509_ID "<peer>\nname b\npeer-fingerprint " FP_A "\n</peer>\n"
			  "<peer>\nname c\npeer-fingerprint " FP_A "\n</peer>\n",
	       "<peer> b and c: the same identity");
	CHECK(parse(TC RAWKEY "<peer>\nname b\npeer-fingerprint " FP_A "\n"
			      "</peer>\n<peer>\nname c\npubkey P\n</peer>\n") == 0);
}

static void test_peer_tls_crypt_errors(void)
{
	REJECT(TC RAWKEY "<peer>\nname b\npubkey P\ntls-crypt\n</peer>\n",
	       "<peer>: bad or duplicate tls-crypt");
	REJECT(TC RAWKEY "<peer>\nname b\npubkey P\ntls-crypt x\n"
			 "tls-crypt y\n</peer>\n",
	       "<peer>: bad or duplicate tls-crypt");
	REJECT(TC RAWKEY "<peer>\nname b\npubkey P\n<tls-crypt>\nA\n"
			 "</tls-crypt>\ntls-crypt y\n</peer>\n",
	       "<peer>: bad or duplicate tls-crypt");
	REJECT(TC RAWKEY "<peer>\nname b\npubkey P\ntls-crypt y\n"
			 "<tls-crypt>\nA\n</tls-crypt>\n</peer>\n",
	       "<peer>: duplicate tls-crypt");
	REJECT(TC RAWKEY "<peer>\nname b\npubkey P\n<tls-crypt>\nA\n"
			 "</peer>\n",
	       "<peer>: unterminated <tls-crypt> block");
	REJECT(TC RAWKEY "<peer>\nname b\npubkey P\n<tls-crypt>\nA\n"
			 "</tls-crypt> x\n</peer>\n",
	       "<peer>: text after the <tls-crypt> block");
	/* a <peer>'s tls-crypt-v2 key needs our server key */
	REJECT(TC RAWKEY "<peer>\nname b\npubkey P\ntls-crypt-v2 s.key\n"
			 "</peer>\n",
	       "<peer> b: tls-crypt-v2 needs our tls-crypt-v2-server key");
	REJECT(TC RAWKEY "<peer>\nname b\npubkey P\n<cert>\nA\n</cert>\n"
			 "</peer>\n",
	       "<peer>: unknown directive '<cert>'");
}

static void test_peer_identity_halves(void)
{
	REJECT(TC "key node.key\n" PEER_PUB("node-b"),
	       "<peer> blocks need privkey/pubkey or cert/key");
	/* the raw key may serve the mesh next to <connection> servers */
	CHECK(parse(TC RAWKEY X509_ID "ca c\n<connection>\nremote h\n"
				      "</connection>\n" PEER_PUB("node-b")) ==
	      0);
}

static void test_peer_body_whitespace(void)
{
	/* CRLF line endings and trailing blanks never reach the values */
	CHECK(parse(TC RAWKEY "<peer>\r\nname node-b \r\npubkey PUB_B\t\r\n"
			      "remote 192.0.2.1 1195\r\n</peer>\n") == 0);
	CHECK(!strcmp(A.peers[0].name, "node-b"));
	CHECK(!strcmp(A.peers[0].pubkey_b64, "PUB_B"));
	CHECK(A.peers[0].remotes[0].port == 1195);
	REJECT(TC RAWKEY "<peer>\nname\npubkey P\n</peer>\n",
	       "requires a 'name' and either");
	REJECT(TC RAWKEY "<peer>\nname a\tb\npubkey P\n</peer>\n",
	       "must be 1-63 characters without spaces");
}

static void test_peer_table_full(void)
{
	char conf[8192];
	size_t n = 0;

	n += snprintf(conf + n, sizeof(conf) - n, TC RAWKEY);
	for (int i = 0; i <= MAX_PEERS; i++)
		n += snprintf(conf + n, sizeof(conf) - n,
			      "<peer>\nname p%d\npubkey P%d\n</peer>\n", i, i);
	REJECT(conf, "too many <peer> blocks (max 16)");
}

/* Build a config with @pulls one-remote <pull> blocks and @dialed dialing
 * plus @listening non-dialing <peer>s */
static int parse_counts(int pulls, int dialed, int listening)
{
	static char conf[16384];
	size_t n = 0;

	n += snprintf(conf + n, sizeof(conf) - n, TC RAWKEY X509_ID "ca c\n");
	for (int i = 0; i < pulls; i++)
		n += snprintf(conf + n, sizeof(conf) - n,
			      "<pull>\nremote 192.0.2.%d\n</pull>\n", i + 1);
	for (int i = 0; i < dialed + listening; i++)
		n += snprintf(conf + n, sizeof(conf) - n,
			      "<peer>\nname p%d\npubkey P%d\n%s</peer>\n", i,
			      i, i < dialed ? "remote 198.51.100.1\n" : "");
	return parse(conf);
}

static void test_link_count(void)
{
	/* only the <peer>s we dial take a link */
	CHECK(parse_counts(MAX_REMOTES - 1, 1, MAX_PEERS - 1) == 0);
	CHECK(parse_counts(MAX_REMOTES - 1, 2, 0) < 0);
	CHECK_LOG("too many servers and dialed <peer> blocks");
	/* the bare remotes are one server, however many */
	CHECK(parse_counts(MAX_REMOTES - 2, 1, 0) == 0);
	CHECK(parse(TC RAWKEY X509_ID "ca c\nremote h1\nremote h2\n"
				      "<peer>\nname a\npubkey P\nremote x\n"
				      "</peer>\n") == 0);
	CHECK(A.remote_count == 2 && A.peer_count == 1);
	CHECK(parse_counts(0, 0, MAX_PEERS) == 0);
	CHECK(parse_counts(0, MAX_REMOTES, 0) == 0);
}

/* iroute: networks behind a <peer>, parsed and normalised */
static void test_peer_iroutes(void)
{
	CHECK(parse(TC RAWKEY "ifconfig 10.10.0.1\n"
			      "<peer>\nname b\npubkey PUB_B\n"
			      "vpn-ip 10.10.0.2\nvpn-ip fd00:10::2\n"
			      "iroute 192.0.2.0/24\n"
			      "iroute 2001:db8:b:0::/48\n"
			      "iroute 198.51.100.7/32\n"
			      "</peer>\n"
			      "<peer>\nname c\npubkey PUB_C\nvpn-ip 10.10.0.3\n"
			      "iroute 192.0.2.128/25\n" /* overlapping: fine */
			      "</peer>\n") == 0);
	CHECK(A.peer_count == 2);

	const struct peer_id *pe = &A.peers[0];

	CHECK(pe->iroute_count == 3);
	CHECK(pe->iroutes[0].fam == AF_INET && pe->iroutes[0].prefix == 24 &&
	      !strcmp(pe->iroutes[0].dst, "192.0.2.0"));
	CHECK(pe->iroutes[1].fam == AF_INET6 && pe->iroutes[1].prefix == 48 &&
	      !strcmp(pe->iroutes[1].dst, "2001:db8:b::"));
	CHECK(!strcmp(pe->iroutes[2].dst, "198.51.100.7") &&
	      pe->iroutes[2].prefix == 32);
	CHECK(A.peers[1].iroute_count == 1);
}

#define IR_PEER(name, pins, lines) \
	"<peer>\nname " name "\npubkey PUB_" name "\n" pins lines "</peer>\n"
#define PIN4 "vpn-ip 10.10.0.2\n"
#define PIN6 "vpn-ip fd00::2\n"

static void test_peer_iroute_errors(void)
{
	REJECT(TC RAWKEY IR_PEER("b", PIN4, "iroute 192.0.2.0\n"),
	       "bad iroute '192.0.2.0' (want PREFIX/LEN)");
	REJECT(TC RAWKEY IR_PEER("b", PIN4, "iroute nope/24\n"),
	       "bad iroute 'nope/24'");
	REJECT(TC RAWKEY IR_PEER("b", PIN4, "iroute 192.0.2.0/2x\n"),
	       "bad iroute '192.0.2.0/2x'");
	REJECT(TC RAWKEY IR_PEER("b", PIN4, "iroute 192.0.2.0/-1\n"),
	       "bad iroute");
	REJECT(TC RAWKEY IR_PEER("b", PIN4, "iroute 0.0.0.0/0\n"),
	       "the prefix length must be /8-/32 (IPv4) or /16-/128 (IPv6)");
	REJECT(TC RAWKEY IR_PEER("b", PIN4, "iroute 192.0.2.0/33\n"),
	       "the prefix length must be");
	REJECT(TC RAWKEY IR_PEER("b", PIN6, "iroute 2000::/3\n"),
	       "the prefix length must be");
	REJECT(TC RAWKEY IR_PEER("b", PIN4, "iroute 192.0.2.1/24\n"),
	       "iroute '192.0.2.1/24' has host bits set");
	REJECT(TC RAWKEY IR_PEER("b", PIN6, "iroute 2001:db8:b::1/48\n"),
	       "has host bits set");
	REJECT(TC RAWKEY IR_PEER("b", PIN4,
				 "iroute 192.0.2.0/24\niroute 192.0.2.0/24\n"),
	       "duplicate iroute '192.0.2.0/24'");
	/* the vpn-ip of the family: the peer is found by it */
	REJECT(TC RAWKEY IR_PEER("b", "", "iroute 192.0.2.0/24\n"),
	       "<peer> b: iroute 192.0.2.0/24 needs a vpn-ip of its family");
	REJECT(TC RAWKEY IR_PEER("b", PIN4, "iroute 2001:db8::/32\n"),
	       "<peer> b: iroute 2001:db8::/32 needs a vpn-ip of its family");
	/* one network, one peer */
	REJECT(TC RAWKEY IR_PEER("b", PIN4, "iroute 192.0.2.0/24\n")
		   IR_PEER("c", "vpn-ip 10.10.0.3\n", "iroute 192.0.2.0/24\n"),
	       "iroute 192.0.2.0/24 behind both <peer> b and c");
	/* nor our own address, nor a peer's */
	REJECT(TC RAWKEY "ifconfig 192.0.2.9\n"
		   IR_PEER("b", PIN4, "iroute 192.0.2.0/24\n"),
	       "<peer> b: iroute 192.0.2.0/24 covers our own address 192.0.2.9");
	REJECT(TC RAWKEY IR_PEER("b", PIN4, "iroute 10.10.0.0/24\n"),
	       "<peer> b: iroute 10.10.0.0/24 covers the vpn-ip 10.10.0.2 of <peer> b");
	REJECT(TC RAWKEY IR_PEER("b", PIN4, "iroute 10.20.0.0/16\n")
		   IR_PEER("c", "vpn-ip 10.20.0.3\n", ""),
	       "covers the vpn-ip 10.20.0.3 of <peer> c");
	{
		char conf[2048];
		size_t n = snprintf(conf, sizeof(conf),
				    TC RAWKEY "<peer>\nname b\npubkey P\n" PIN4);

		for (int i = 0; i <= MAX_IROUTES; i++)
			n += snprintf(conf + n, sizeof(conf) - n,
				      "iroute 192.0.%d.0/24\n", i);
		snprintf(conf + n, sizeof(conf) - n, "</peer>\n");
		REJECT(conf, "<peer>: too many iroutes (max 16)");
	}
}

/* @text as a profile from the helper, into a fresh A */
static int helper_parse(const char *text)
{
	static char buf[1024];

	unit_log_reset();
	config_release(&A);
	memset(&A, 0, sizeof(A));
	snprintf(buf, sizeof(buf), "%s", text);
	return config_load_helper_text(buf, &A);
}

#define SEED "XVodLy6N7IDa8+1kFAiAP1BoCHyKtFCcb0Cl4ap4iaA="

/* In a profile from the helper, a one-line tls-crypt is a key (a seed or
 * a whole key, in base64) wherever it is, and never a file
 */
static void test_helper_tls_crypt(void)
{
	static char whole[345];

	memset(whole, 'A', 342);
	memcpy(whole + 342, "==", 3);

	CHECK(helper_parse("tls-crypt " SEED "\n") == 0);
	CHECK(A.keys_only && !strcmp(A.tls_crypt_file, SEED));
	CHECK(helper_parse("tls-crypt ta.key\n") < 0);
	CHECK_LOG("'tls-crypt FILE' is not allowed in a profile from the helper");

	char buf[512];

	snprintf(buf, sizeof(buf), "tls-crypt %s\n", whole);
	CHECK(helper_parse(buf) == 0);

	CHECK(helper_parse("<pull>\nremote 192.0.2.1\ntls-crypt " SEED
			   "\n</pull>\n") == 0);
	CHECK(helper_parse("<pull>\nremote 192.0.2.1\ntls-crypt ta.key\n"
			   "</pull>\n") < 0);
	CHECK_LOG("<pull>: 'tls-crypt FILE' is not allowed");

	CHECK(helper_parse("<peer>\nname b\npubkey PUB_B\ntls-crypt " SEED
			   "\n</peer>\n") == 0);
	CHECK(A.peer_count == 1 && !strcmp(A.peers[0].tls_crypt_file, SEED));
	CHECK(helper_parse("<peer>\nname b\npubkey PUB_B\n"
			   "tls-crypt /etc/ta.key\n</peer>\n") < 0);
	CHECK_LOG("<peer>: 'tls-crypt FILE' is not allowed");
	/* 44 characters, but not base64 of 32 bytes */
	CHECK(helper_parse("<peer>\nname b\npubkey PUB_B\ntls-crypt "
			   "../../../../../../../../../../../../etc/ta.k"
			   "\n</peer>\n") < 0);

	/* elsewhere a file is fine */
	CHECK(parse("tls-crypt ta.key\n" RAWKEY PEER_PUB("b")) == 0);
	CHECK(!A.keys_only);
}

#define V2_SERVER                                                 \
	"<tls-crypt-v2-server>\n"                                 \
	"-----BEGIN OpenVPN tls-crypt-v2 server key-----\nAAAA\n" \
	"-----END OpenVPN tls-crypt-v2 server key-----\n"         \
	"</tls-crypt-v2-server>\n"

/* tls-crypt-v2 <peer>s beside others: what each needs */
static void test_peer_tls_crypt_v2_mixed(void)
{
	/* a v2 <peer>, one under its own tls-crypt key, and a stock server
	 * under the global v2 key: no global tls-crypt needed */
	CHECK(parse(RAWKEY X509_ID "ca ca.crt\ntls-crypt-v2 c.key\n"
			"tls-crypt-v2-server s.key\nremote 192.0.2.1\n"
			"<peer>\nname a\npubkey PUB_a\ntls-crypt-v2 a.key\n"
			"</peer>\n<peer>\nname b\npubkey PUB_b\n"
			"tls-crypt t.key\n</peer>\n") == 0);
	CHECK(!strcmp(A.tls_crypt_v2_file, "c.key"));
	CHECK(!strcmp(A.peers[0].tls_crypt_v2_file, "a.key") &&
	      !A.peers[1].tls_crypt_v2_file);
	/* a <peer> with no key of its own still needs the global one */
	REJECT(RAWKEY "tls-crypt-v2-server s.key\n"
		      "<peer>\nname a\npubkey PUB_a\ntls-crypt-v2 a.key\n"
		      "</peer>\n" PEER_PUB("b"),
	       "<peer> b: tls-crypt is required");
	CHECK(parse(TC RAWKEY "tls-crypt-v2-server s.key\n"
			      "<peer>\nname a\npubkey PUB_a\n"
			      "tls-crypt-v2 a.key\n</peer>\n" PEER_PUB("b")) ==
	      0);
	/* a fingerprint <peer> */
	CHECK(parse(RAWKEY V2_SERVER "<peer>\nname a\npeer-fingerprint " FP_A
				     "\ntls-crypt-v2 a.key\n</peer>\n") == 0);
	/* the server key alone is no error */
	CHECK(parse(TC RAWKEY "tls-crypt-v2-server s.key\n" PEER_PUB("b")) ==
	      0);
}

static void test_peer_tls_crypt_v2_block_errors(void)
{
	REJECT(RAWKEY V2_SERVER "<peer>\nname n\npubkey P\n<tls-crypt-v2>\n"
				V2_KEY "</peer>\n",
	       "<peer>: unterminated <tls-crypt-v2> block");
	REJECT(RAWKEY V2_SERVER "<peer>\nname n\npubkey P\n<tls-crypt-v2>\n"
				V2_KEY "</tls-crypt-v2> x\n</peer>\n",
	       "<peer>: text after the <tls-crypt-v2> block");
	REJECT(RAWKEY V2_SERVER "<peer>\nname n\npubkey P\ntls-crypt-v2 a\n"
				"<tls-crypt-v2>\n" V2_KEY
				"</tls-crypt-v2>\n</peer>\n",
	       "<peer>: duplicate tls-crypt-v2");
	REJECT(RAWKEY V2_SERVER "<peer>\nname n\npubkey P\n<tls-crypt-v2>\n"
				V2_KEY "</tls-crypt-v2>\ntls-crypt-v2 a\n"
				"</peer>\n",
	       "bad or duplicate tls-crypt-v2");
	REJECT(RAWKEY V2_SERVER "<peer>\nname n\npubkey P\ntls-crypt-v2\n"
				"</peer>\n",
	       "bad or duplicate tls-crypt-v2");
}

/* In a profile from the helper, tls-crypt-v2 keys come inline only */
static void test_helper_tls_crypt_v2(void)
{
	CHECK(helper_parse("tls-crypt-v2-server /etc/s.key\n") < 0);
	CHECK_LOG("'tls-crypt-v2-server FILE' is not allowed in a profile");
	CHECK(helper_parse(RAWKEY "<peer>\nname b\npubkey PUB_B\n"
				  "tls-crypt-v2 /etc/b.key\n</peer>\n") < 0);
	CHECK_LOG("<peer>: 'tls-crypt-v2 FILE' is not allowed");
	CHECK(helper_parse(RAWKEY V2_SERVER "<peer>\nname b\npubkey PUB_B\n"
					    "<tls-crypt-v2>\n" V2_KEY
					    "</tls-crypt-v2>\n</peer>\n") == 0);
	CHECK(A.tls_crypt_v2_server_inline && A.peers[0].tls_crypt_v2_inline);
}

/* The helper's own options, and an embedder's, are no profile's */
static void test_helper_own_options(void)
{
	static const char *const own[] = { "tun-fd", "helper", "config-handle",
					   "dco-handle" };
	char text[64], why[96];

	for (size_t i = 0; i < sizeof(own) / sizeof(own[0]); i++) {
		snprintf(text, sizeof(text), "%s 7\n", own[i]);
		snprintf(why, sizeof(why),
			 "'%s' is not allowed in a profile from the helper",
			 own[i]);
		CHECK(helper_parse(text) < 0);
		CHECK_LOG(why);
	}
}

/* A tap device is refused, told as stock tells it */
static void test_tap(void)
{
	CHECK(parse(TC RAWKEY "dev tun\n") == 0);
	CHECK(parse(TC RAWKEY "dev vpn0\ndev-type tun\n") == 0);
	CHECK(parse(TC RAWKEY "dev-type tun\ndev tap0\n") == 0);
	REJECT(TC RAWKEY "dev tap0\n",
	       "'dev tap0' is not supported: uvpn is tun only");
	REJECT(TC RAWKEY "dev tun0\ndev-type tap\n",
	       "'dev-type tap' is not supported: uvpn is tun only");
}

/* A file with a NUL in it is refused: what follows would go unread */
static void test_nul(void)
{
	static const char text[] = TC RAWKEY "verb 3\n\0remote h\n";
	char *argv[] = { "uvpn", "--config", (char *)unit_write_file(""),
			 NULL };
	FILE *f = fopen(argv[2], "w");

	CHECK(f && fwrite(text, 1, sizeof(text) - 1, f) == sizeof(text) - 1);
	if (f)
		fclose(f);
	unit_log_reset();
	CHECK(parse_args(3, argv, &A) < 0);
	CHECK_LOG("a NUL byte in it");
	unlink(argv[2]);
}

/* How a profile from the helper is read: what is a line, a blank and a
 * block.  A check that read these differently let an option through
 */
static void test_helper_reading(void)
{
	/* a closing line may be indented: the block ends there */
	CHECK(helper_parse("<ca>\nA\n  </ca>\nca some.file\n") < 0);
	CHECK_LOG("config-handle:4: in option 'ca'");
	CHECK(helper_parse("<ca>\nA\n</ca> ca some.file\n") < 0);
	CHECK_LOG("config-handle:1: text after </ca>");
	/* a tag is matched as written: <PULL> is a block uvpn skips whole,
	 * and only </PULL> ends it */
	CHECK(helper_parse("<PULL>\nca some.file\n</PULL>\n") == 0);
	CHECK(helper_parse("<PULL>\nremote 192.0.2.1\n</pull>\n") < 0);
	CHECK_LOG("unterminated <PULL> block");
	/* <> is a block, with no name */
	CHECK(helper_parse("<>\nca some.file\n</>\n") == 0);
	CHECK(helper_parse("<>\nremote 192.0.2.1\n") < 0);
	CHECK_LOG("unterminated <> block");
	/* \v and \f are blanks around a line, and in a block's line */
	CHECK(helper_parse("\v\fca some.file\f\n") < 0);
	CHECK_LOG("'ca FILE' is not allowed");
	CHECK(helper_parse("<pull>\nremote 192.0.2.1\nca\vsome.file\n"
			   "</pull>\n") < 0);
	CHECK_LOG("<pull>: 'ca FILE' is not allowed");
	/* a block in a block does not end the outer one */
	CHECK(helper_parse("<pull>\nremote 192.0.2.1\n<ca>\nA\n</ca>\n"
			   "key some.file\n</pull>\n") < 0);
	CHECK_LOG("<pull>: 'key FILE' is not allowed");
	/* no option in a comment or in a block's content */
	CHECK(helper_parse("# ca some.file\n; key some.file\n"
			   "<ca>\nca some.file\n</ca>\n") == 0);
}

int main(void)
{
	unit_init();
	RUN(test_peer_pubkey_remotes);
	RUN(test_peer_fingerprint_x509);
	RUN(test_peer_mixed_identities);
	RUN(test_peer_block_errors);
	RUN(test_peer_iroutes);
	RUN(test_peer_tls_crypt_v2);
	RUN(test_peer_tls_crypt_v2_mixed);
	RUN(test_peer_tls_crypt_v2_block_errors);
	RUN(test_peer_iroute_errors);
	RUN(test_peer_names);
	RUN(test_mesh_identity_required);
	RUN(test_pull_blocks);
	RUN(test_pull_errors);
	RUN(test_tls_groups);
	RUN(test_crlf_config);
	RUN(test_inline_block_end);
	RUN(test_tls_crypt_v2);
	RUN(test_pull_inline_tls_crypt);
	RUN(test_standby);
	RUN(test_pull_directive_gone);
	RUN(test_server_remotes);
	RUN(test_connection_no_credentials);
	RUN(test_refused_block_wiped);
	RUN(test_old_mesh_config_hint);
	RUN(test_pull_remote_cert_tls);
	RUN(test_ifconfig_addresses);
	RUN(test_config_release);
	RUN(test_log_capture);
	RUN(test_auth_needs_server);
	RUN(test_connection_alternatives);
	RUN(test_servers_and_mesh_together);
	RUN(test_link_count);
	RUN(test_peer_tls_crypt_required);
	RUN(test_helper_tls_crypt);
	RUN(test_helper_tls_crypt_v2);
	RUN(test_helper_own_options);
	RUN(test_tap);
	RUN(test_nul);
	RUN(test_helper_reading);
	RUN(test_peer_identity_halves);
	RUN(test_peer_body_whitespace);
	RUN(test_peer_table_full);
	RUN(test_peer_own_tls_crypt);
	RUN(test_peer_tls_crypt_errors);
	RUN(test_peer_same_identity);
	RUN(test_wire_filter);
	RUN(test_wire_filter_cli);
	RUN(test_wire_filter_errors);
	RUN(test_wire_filter_helper);
	RUN(test_stock_plugin);
	return unit_done();
}

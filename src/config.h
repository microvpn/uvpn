/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — configuration parsing (command line and config file)
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#ifndef UVPN_CONFIG_H
#define UVPN_CONFIG_H

#include <stdbool.h>
#include <stdint.h>

#define MAX_PEERS 65536 /* <peer> blocks and remotes outside them */
#define PEER_NAME_MAX 64
#define REMOTE_HOST_MAX 253 /* a DNS name */
#define MAX_PEER_REMOTES 16 /* the alternatives of one peer */
#define MAX_REMOTES 32 /* of all peers together */
#define MAX_FPS 65536 /* the peer-fingerprints of one list */

/*
 * Transport protocol.  UNSET (the zero-initialised default) means "inherit":
 * a per-remote UNSET falls back to the global --proto, and a global UNSET
 * falls back to UDP.  TCP carries every packet (control and data) over one
 * byte stream with OpenVPN's 2-byte big-endian length prefix.
 */
enum uvpn_proto {
	UVPN_PROTO_UNSET = 0,
	UVPN_PROTO_UDP,
	UVPN_PROTO_TCP,
};

/*
 * SHA-256 certificate fingerprints (peer-fingerprint), on the heap.  Sorted
 * once the config is read, for fp_list_has.  A copy of a conn_cfg shares its
 * list; config_free frees each list once.
 */
struct fp_list {
	uint8_t (*fp)[32];
	int count;
	int cap;
};

bool fp_list_has(const struct fp_list *l, const uint8_t *fp);
/* Whether @a and @b (both sorted) hold the same fingerprints */
bool fp_list_same(const struct fp_list *a, const struct fp_list *b);
/* A copy of @src in @dst, which owns it; -1 when out of memory */
int fp_list_copy(struct fp_list *dst, const struct fp_list *src);
void fp_list_free(struct fp_list *l);

/*
 * How uvpn connects to a peer: its credentials and the settings that apply
 * to one server.  Each certificate, key and CA is a file or inline PEM (an
 * OpenVPN-style <cert>...</cert> block; inline wins).  All pointers
 * reference the config-file buffer (or argv), which lives for the process
 * lifetime.
 */
struct conn_cfg {
	const char *cert_file, *cert_inline;
	const char *key_file, *key_inline;
	const char *ca_file, *ca_inline;
	struct fp_list fps; /* peer-fingerprints */
	const char *tls_crypt; /* a file, or the key in base64 */
	const char *tls_crypt_inline; /* a <tls-crypt> block */
	const char *tls_crypt_v2; /* a client key: a file, or its PEM */
	bool no_tls_crypt; /* a server we pull from that has none: explicit */
	/* auth-user-pass: a file, or an inline <auth-user-pass> block (two
	 * lines, user and pass; a uvpn extension, stock has no inline form)
	 */
	const char *auth_user_pass_file, *auth_user_pass_inline;
	/* remote-cert-tls server: the server must present a TLS server
	 * certificate (keyUsage + EKU serverAuth), as in stock
	 */
	bool remote_cert_tls_server;
	/* tls-groups: the key-exchange groups to offer; NULL = the hybrid
	 * ML-KEM ones
	 */
	const char *tls_groups;
	/* the wait for a server that does not answer; 0 = the handshake
	 * window
	 */
	int server_poll_timeout;
	int proto; /* enum uvpn_proto for its remotes; UNSET = --proto */
};

/*
 * One address of a peer: "remote HOST [PORT] [PROTO]", or a <connection>
 * block, which may also hold settings of its own.
 */
struct remote_cfg {
	const char *host;
	int port; /* 0 = --port */
	int proto; /* UNSET = the peer's */
	/* a <connection>'s settings, those it does not set taken from its
	 * peer; NULL = the peer's
	 */
	struct conn_cfg *own;
};

/*
 * A peer: one session at a time, to one of its remotes, which are
 * alternatives tried in turn.  Either a server uvpn pulls from, or a mesh
 * node, which is trusted by its raw public key and may have no remote (it
 * connects to us).
 */
struct peer_cfg {
	/* "profile" for the profile's own server; NULL for a mesh remote
	 * given outside a <peer> block
	 */
	const char *name;
	bool pull; /* a server */
	bool top; /* the profile's own (its remotes are given at the top) */
	/* a mesh node's public key (base64 DER SPKI), the role a
	 * certificate's common name would play, and its optional 'vpn-ip'
	 * pins: the only VPN IPs it may claim, one per family
	 */
	const char *pubkey_b64;
	const char *vpn_ip4;
	const char *vpn_ip6;
	struct conn_cfg conn;
	struct remote_cfg remotes[MAX_PEER_REMOTES];
	int remote_count;
	bool remote_random; /* try the remotes in a random order */
	int port; /* its remotes' default port (port in a profile); 0 = --port */
};

struct peer_key {
	uint8_t hash[32];
	int peer;
};

struct peer_name {
	const char *name;
	int peer;
};

/*
 * Parsed configuration: the peers, and what applies to the whole instance.
 */
struct args {
	/* In the order given: the profile's own server ("profile", with
	 * pull), each remote given at the top without pull (a mesh peer of
	 * its own), and the <peer> blocks.
	 */
	struct peer_cfg *peers; /* on the heap, freed by config_free */
	int peer_count;
	int peer_cap;
	/* The mesh peers (those with a pubkey), indexed once the config is
	 * read: by the SHA-256 of their DER public key, and by name.  Each
	 * entry is an index into peers.
	 */
	struct peer_key *keys;
	int key_count;
	struct peer_name *names;
	int name_count;
	/* The settings given at the top: the profile's own server's, those of
	 * the mesh remotes given there, and ours toward mesh peers that
	 * connect to us
	 */
	struct conn_cfg conn;
	int port;
	int proto; /* enum uvpn_proto; global default, UNSET = UDP */
	const char *dev;
	/* Raw-key (WireGuard-style) authentication: our own Ed25519 keypair
	 * (base64); the mesh peers trusted are the peers with a pubkey.
	 * Setting privkey selects raw-key mode, mutually exclusive with
	 * cert/key/ca/peer-fingerprint.
	 */
	const char *privkey_b64;
	const char *pubkey_b64;
	const char *local_vpn4;
	const char *peer_vpn4; /* optional 2nd ifconfig arg (p2p peer) */
	const char *local_vpn6;
	const char *peer_vpn6; /* optional 2nd ifconfig-ipv6 arg (p2p peer) */
	int keepalive_interval;
	int keepalive_timeout;
	int reneg_sec;
	/* the remotes at the top are a server to pull from (set too by a
	 * server in a <peer> block)
	 */
	int pull;
	/* Locally-configured redirect-gateway: send the default route through
	 * the tunnel without waiting for the server to push it (like stock
	 * OpenVPN's client-side --redirect-gateway).  Reported to the embedder
	 * via platform_ops.redirect_gateway, same as a pushed one.
	 */
	bool redirect_gw4;
	bool redirect_gw6;
	int tun_fd; /* >= 0: externally-owned tun fd (managed-tun mode) */
	/* --auth-user-pass was given on the command line (strict: it then
	 * requires --pull; from a config file it is ignored with a warning)
	 */
	bool auth_user_pass_cli;
};

/*
 * parse_args - parse the command line into @a.
 *
 * Supports the same options as the config file (prefixed with "--"),
 * plus "--config FILE" which loads a config file in place.
 * Returns 0 on success, -1 on error (after printing a message; any inline
 * credentials read are wiped).
 */
int parse_args(int argc, char **argv, struct args *a);

/*
 * config_wipe_inline_creds - erase every inline <auth-user-pass> block of
 * @a (at the top, and of every peer and <connection>) from the config buffer, which lives for
 * the process lifetime, and drop the pointers.  Called once the
 * credentials have been copied where they are used.
 */
void config_wipe_inline_creds(struct args *a);

/*
 * config_load - parse an OpenVPN-style config file into @a.
 *
 * One option per line (no "--" prefix), '#'/';' comments, and inline
 * blocks: <ca> <cert> <key> <tls-crypt> <tls-crypt-v2> <peer-fingerprint>
 * <auth-user-pass> <connection> (a remote with settings of its own) and
 * <peer> (a mesh peer, or a server with its own remotes and settings).
 * The file content is kept in memory for the process lifetime.
 * Returns 0 on success, -1 on error (after printing a message).
 */
int config_load(const char *path, struct args *a);

/*
 * config_peer_by_key - the mesh peer whose public key has the SHA-256 @hash
 * (of its DER SubjectPublicKeyInfo), the first in the config if several;
 * NULL if none.
 */
const struct peer_cfg *config_peer_by_key(const struct args *a,
					  const uint8_t *hash);

/* config_peer_by_name - the mesh peer named @name, or NULL */
const struct peer_cfg *config_peer_by_name(const struct args *a,
					   const char *name);

/*
 * config_free - free what parse_args allocated for @a: the peers, their
 * indexes, the <connection>s' own settings and the peer-fingerprint lists.
 */
void config_free(struct args *a);

void usage(const char *prog);

#endif /* UVPN_CONFIG_H */

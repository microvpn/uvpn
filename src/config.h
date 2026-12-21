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

#define MAX_REMOTES 16
#define MAX_ALTS 16 /* failover remotes of one server or peer */
#define MAX_FPS 16
#define MAX_PEERS 16
#define MAX_IROUTES 16 /* networks behind one <peer> */
#define MAX_WIRE_PLUGINS 8
#define MAX_WIRE_ARGS 6

/* A 'wire-filter NAME [ARGS...]' line; a NULL name: none given.  The name
 * "none", only in a <pull>, is no filter. */
struct wire_conf {
	const char *name;
	const char *argv[MAX_WIRE_ARGS + 1]; /* NULL-terminated */
	int argc;
};

/*
 * Transport protocol.  UNSET (the zero-initialised default) means "inherit":
 * a per-remote UNSET falls back to the global --proto, and a global UNSET
 * falls back to UDP.  TCP carries every packet (control and data) over one
 * byte stream with the protocol's 2-byte big-endian length prefix.
 */
enum uvpn_proto {
	UVPN_PROTO_UNSET = 0,
	UVPN_PROTO_UDP,
	UVPN_PROTO_TCP,
};

/*
 * One transport address to dial: "remote HOST [PORT] [PROTO]".  A 0 port
 * means the global --port; UNSET proto inherits the global --proto.
 */
struct remote_addr {
	const char *host;
	int port;
	int proto; /* enum uvpn_proto */
};

/*
 * A trusted mesh peer (<peer> block): its public key (base64 DER SPKI, for
 * raw-key authentication) or its certificate's SHA-256 fingerprint, and the
 * local name to identify it by — the role a certificate's common name would
 * play.  Strings point into the config-file buffer (or argv), which lives
 * until the run ends.
 */
/* A network behind a <peer>, masked; @dst its address in text form */
struct peer_iroute {
	int fam; /* AF_INET / AF_INET6 */
	uint8_t net[16];
	int prefix;
	char dst[46];
};

struct peer_id {
	const char *name;
	/* exactly one: its raw public key, or its certificate fingerprint */
	const char *pubkey_b64;
	uint8_t fp[32];
	bool has_fp;
	/* where to dial it: failover alternatives; none = it dials us */
	struct remote_addr remotes[MAX_ALTS];
	int remote_count;
	/* optional 'vpn-ip' pins (validated literals; NULL = none): the
	 * only VPN IPs this peer may claim, one per family
	 */
	const char *vpn_ip4;
	const char *vpn_ip6;
	/* 'iroute's: the networks behind it, routed to it while it is up;
	 * each with a vpn-ip pin of its family
	 */
	struct peer_iroute iroutes[MAX_IROUTES];
	int iroute_count;
	/* its own tls-crypt key, a file or base64 ('tls-crypt') or a nested
	 * <tls-crypt> block; none = the global one */
	const char *tls_crypt_file, *tls_crypt_inline;
	/* or the tls-crypt-v2 client key we send to it under, wrapped under
	 * its server key: a file ('tls-crypt-v2') or a nested block */
	const char *tls_crypt_v2_file, *tls_crypt_v2_inline;
};

/*
 * A server to pull from (<pull> block): failover remotes plus the client
 * cert/key, CA or peer-fingerprint, and tls-crypt key to use, letting one
 * uvpn talk to several stock servers each with its own identity.  Also one
 * <connection> block of the main server, which holds only its remotes and
 * proto.
 * cert/key/ca may be given as a file path or as a nested inline PEM block
 * (<cert>...</cert> etc.; inline wins, as globally); either form overrides the
 * global default, and a field left unset inherits it, but for the trust: a
 * block setting a ca or fingerprints uses only its own, and fingerprints
 * then take precedence over the ca.  All pointers reference the config-file
 * buffer, which lives until the run ends.
 */
struct conn_creds {
	const char *name; /* <pull> 'name': its label in logs; NULL = none */
	/* failover alternatives, tried in order (at least one) */
	struct remote_addr remotes[MAX_ALTS];
	int remote_count;
	bool remote_random; /* try them in a random order instead */
	bool remote_cert_tls; /* <pull>: the server must present a server cert */
	int proto; /* the block's 'proto': default for its remotes */
	const char *cert_file, *cert_inline;
	const char *key_file, *key_inline;
	const char *ca_file, *ca_inline;
	const char *tls_crypt; /* file or base64; NULL = inherit global */
	const char *tls_crypt_v2; /* client key file; NULL = inherit global */
	const char *tls_groups; /* <pull>: NULL = inherit the global */
	/* the same keys given inline, as nested blocks */
	const char *tls_crypt_inline, *tls_crypt_v2_inline;
	uint8_t fps[MAX_FPS][32];
	int fp_count; /* 0 and no ca = inherit the global trust */
	/* this server's own auth-user-pass (file, or a nested inline block;
	 * inline wins); both NULL = none sent (never inherited)
	 */
	const char *auth_user_pass_file, *auth_user_pass_inline;
	struct wire_conf wire; /* <pull>: none given = the global one */
};

#define MAX_CONFIG_FILES 16 /* config files one parse may read */

/* The buffers of the config files one parse read */
struct config_files {
	struct {
		char *data;
		size_t len;
	} file[MAX_CONFIG_FILES];
	int count;
};

/*
 * Parsed configuration.
 *
 * Every credential can be given as a file path (cert_file, ...) or as
 * inline PEM/key material (cert_inline, ...) loaded from an OpenVPN-compatible
 * <cert>...</cert> block in the config file.  Inline pointers reference
 * the config-file buffers (files), which live until the run ends.
 */
struct args {
	/* The server: its failover remotes, as bare 'remote's or one per
	 * <connection> block (which carry addresses and a proto only), with
	 * the global credentials below.  Host and port are kept separate, as
	 * in the OpenVPN-compatible "remote HOST [PORT]"; a 0 port means @port below.
	 */
	struct remote_addr remotes[MAX_ALTS];
	int remote_count;
	struct conn_creds connections[MAX_ALTS];
	int connection_count;
	bool remote_random; /* try the server's remotes in a random order */
	/* <pull> blocks: each one more server, with its own credentials
	 * (any field omitted inherits the global one, but auth-user-pass) */
	struct conn_creds pulls[MAX_REMOTES];
	int pull_count;
	int port;
	int proto; /* enum uvpn_proto; global default, UNSET = UDP */
	const char *dev;
	const char *dev_type;
	/* dev as configured: dev becomes the device in use, named by uvpn
	 * when none is configured */
	const char *dev_conf;
	const char *tls_crypt_file, *tls_crypt_inline;
	/* tls-crypt-v2 client key: the servers' (in place of tls-crypt,
	 * which mesh peers keep using)
	 */
	const char *tls_crypt_v2_file, *tls_crypt_v2_inline;
	/* tls-crypt-v2 server key: our own, to learn the key of a <peer>
	 * with a tls-crypt-v2 one from the WKc it sends */
	const char *tls_crypt_v2_server_file, *tls_crypt_v2_server_inline;
	/* tls-groups: the key-exchange groups to offer; NULL = the hybrid
	 * ML-KEM ones.  The mesh's and inbound sessions', and the servers'
	 * unless a <pull> has its own.
	 */
	const char *tls_groups;
	const char *cert_file, *cert_inline;
	const char *key_file, *key_inline;
	const char *ca_file, *ca_inline;
	uint8_t fps[MAX_FPS][32];
	int fp_count;
	/* Mesh: our raw ML-DSA-65 key (base64; presented to mesh peers in
	 * place of cert/key, which then serve only the servers) and the table
	 * of trusted <peer>s.
	 */
	const char *privkey_b64;
	const char *pubkey_b64;
	struct peer_id peers[MAX_PEERS];
	int peer_count;
	/* plugins to load, and the wire filter of the listener and of every
	 * link but a <pull> with its own */
	const char *wire_plugins[MAX_WIRE_PLUGINS];
	int wire_plugin_count;
	struct wire_conf wire;
	const char *local_vpn4;
	const char *peer_vpn4; /* optional 2nd ifconfig arg (p2p peer) */
	const char *local_vpn6;
	const char *peer_vpn6; /* optional 2nd ifconfig-ipv6 arg (p2p peer) */
	int keepalive_interval;
	int keepalive_timeout;
	int reneg_sec;
	/* Locally-configured redirect-gateway: send the default route through
	 * the tunnel without waiting for the server to push it (like the stock
	 * OpenVPN-compatible client-side --redirect-gateway).  Part of the
	 * network settings, same as a pushed one.
	 */
	bool redirect_gw4;
	bool redirect_gw6;
	int tun_fd; /* >= 0: externally-owned tun fd (managed-tun mode) */
	/* auth-user-pass: credentials file (two lines: user, pass) or the
	 * inline <auth-user-pass> block (same two lines; a uvpn extension —
	 * stock has no inline form).  Inline wins when both are set.
	 */
	const char *auth_user_pass_file;
	const char *auth_user_pass_inline;
	/* --auth-user-pass was given on the command line (strict: it then
	 * requires a server; from a config file it is ignored with a warning)
	 */
	bool auth_user_pass_cli;
	/* remote-cert-tls server: pulled servers must present a TLS server
	 * certificate (keyUsage + EKU serverAuth), as in stock
	 */
	bool remote_cert_tls_server;
	/* the profile came from the helper: a one-line tls-crypt is a key,
	 * never a file
	 */
	bool keys_only;
	/* the config named on the command line could not be read: nothing
	 * was said of what it holds
	 */
	bool unread;
	/* the buffers of the config files read, which the pointers above
	 * reference: kept for as long as the config is in use */
	struct config_files files;
	/* the options and blocks in them that uvpn knows: a file with none
	 * is no config, and cannot hold a node in stand-by */
	int file_opts;
#ifdef _WIN32
	/* Run by a privileged helper (docs/PRIVSEP.md): uvpn's end of the
	 * channel, and the ovpn-dco-win device the helper opened; both
	 * inherited HANDLEs, NULL when not given
	 */
	void *helper;
	void *dco_handle;
#endif
};

/*
 * parse_args - parse the command line into @a.
 *
 * Supports the same options as the config file (prefixed with "--"),
 * plus "--config FILE" which loads a config file in place.
 * Returns 0 on success, -1 on error (after printing a message).
 */
int parse_args(int argc, char **argv, struct args *a);

/*
 * config_wipe_inline_creds - erase every inline <auth-user-pass> block of
 * @a (global and per-<pull>) from the config buffer and drop the
 * pointers.  Called once the
 * credentials have been copied where they are used, or the config is
 * refused.
 */
void config_wipe_inline_creds(struct args *a);

/*
 * config_release - erase and free the config file buffers of @a, for a
 * config that is not (or no longer) in use: every pointer into them dies.
 */
void config_release(struct args *a);

/* config_files_release - the same, for buffers set apart from their args */
void config_files_release(struct config_files *f);

/*
 * config_load - parse an OpenVPN-compatible config file into @a.
 *
 * One option per line (no "--" prefix), '#'/';' comments, and inline
 * blocks: <ca> <cert> <key> <tls-crypt> <peer-fingerprint>, <connection>
 * (failover remotes of the server), <pull> (another server, with its own
 * credentials) and <peer> (a mesh peer).
 * The file content is kept in @a until config_release.
 * Returns 0 on success, -1 on error (after printing a message).
 */
int config_load(const char *path, struct args *a);

/*
 * Parse @text, a profile the helper read for uvpn (--config-handle, see
 * docs/PRIVSEP.md): no option in it may name a file, and a one-line
 * tls-crypt is taken as a key.  @text must last as long as @a.  Returns
 * 0, or -1 (logged).
 */
int config_load_helper_text(char *text, struct args *a);

void usage(const char *prog);

#endif /* UVPN_CONFIG_H */

// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn: unit tests of split DNS on an embedder's device: when it is on,
 * the record the system is told, and the filter it sets on libdco
 *
 * One userspace context over the packet interface, with no peer: what
 * the filter answers comes out of the packet interface, and what it lets
 * through goes nowhere.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#define _POSIX_C_SOURCE 200809L /* mkdtemp, setenv */

#include "src/splitdns.c"

#include <arpa/inet.h>
#include <poll.h>

#include "unit.h"

#define CLIENT_PORT 40000
#define QID	    0x1234

static ldco_context_t *dco;
static struct uvpn_netset s;
static char errbuf[256];

/* What came out of the packet interface: the last packet and the count */
static uint8_t rx_pkt[2048];
static size_t rx_len;
static int nrx;

/* What resolve_outside got */
static uint8_t out_q[512];
static size_t out_len;
static uint32_t out_id;
static int nout;

static void on_pkt(const uint8_t *pkt, size_t len, void *data)
{
	(void)data;
	rx_len = len < sizeof(rx_pkt) ? len : sizeof(rx_pkt);
	memcpy(rx_pkt, pkt, rx_len);
	nrx++;
}

static const struct ldco_packet_io pkt_io = { .rx = on_pkt };

static int on_commit(const struct uvpn_netset *set)
{
	(void)set;
	return 0;
}

static void on_outside(uint32_t id, const uint8_t *q, size_t len)
{
	out_id = id;
	out_len = len < sizeof(out_q) ? len : sizeof(out_q);
	memcpy(out_q, q, out_len);
	nout++;
}

/* A device that scopes DNS, and one that does not */
static const struct uvpn_platform_ops scoped_ops = { .commit = on_commit };
static const struct uvpn_platform_ops outside_ops = {
	.commit = on_commit,
	.resolve_outside = on_outside,
};

static void ip4(uint8_t *b, const char *a)
{
	inet_pton(AF_INET, a, b);
}

/* The tunnel 10.8.0.2/24 and fd00:8::2/64 */
static void tunnel(void)
{
	netset_init(&s);
	netset_add_addr(&s, "10.8.0.2", 24);
	netset_add_addr(&s, "fd00:8::2", 64);
}

static void dns(const char *s1, const char *s2, const char *d1,
		const char *d2)
{
	const char *srv[] = { s1, s2 };
	const char *dom[] = { d1, d2 };

	CHECK(netset_add_dns(&s, srv, s2 ? 2 : 1, dom,
			     d2 ? 2 : (d1 ? 1 : 0)) == 0);
}

static bool server_is(const struct netset_dns *d, int i, int fam,
		      const char *addr)
{
	uint8_t b[16];

	inet_pton(fam, addr, b);
	return i < d->nservers && d->servers[i].fam == fam &&
	       !memcmp(d->servers[i].b, b, fam == AF_INET ? 4 : 16);
}

static uint16_t be16(const uint8_t *p)
{
	return (uint16_t)(p[0] << 8 | p[1]);
}

static void put16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}

static uint32_t sum16(uint32_t sum, const uint8_t *p, size_t len)
{
	for (size_t i = 0; i + 1 < len; i += 2)
		sum += (uint32_t)(p[i] << 8 | p[i + 1]);
	if (len & 1)
		sum += (uint32_t)p[len - 1] << 8;
	return sum;
}

static uint16_t fold(uint32_t sum)
{
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (uint16_t)(sum ^ 0xffff);
}

/* Whether IPv4 datagram @p (@len bytes) has valid checksums */
static bool csums_ok(const uint8_t *p, size_t len)
{
	uint32_t ps = sum16(0, p + 12, 8) + 17 + (uint32_t)(len - 20);

	return fold(sum16(0, p, 20)) == 0 &&
	       fold(sum16(ps, p + 20, len - 20)) == 0;
}

/* A query for @name of type A, its length */
static size_t query(uint8_t *m, const char *name)
{
	size_t n = 12;

	memset(m, 0, 12);
	m[0] = QID >> 8;
	m[1] = QID & 0xff;
	m[2] = 0x01; /* RD */
	m[5] = 1;
	while (*name) {
		size_t l = strcspn(name, ".");

		m[n++] = (uint8_t)l;
		memcpy(m + n, name, l);
		n += l;
		name += l;
		if (*name)
			name++;
	}
	m[n++] = 0;
	m[n++] = 0;
	m[n++] = 1;
	m[n++] = 0;
	m[n++] = 1;
	return n;
}

/* An IPv4 datagram carrying @msg from 10.8.0.2:CLIENT_PORT to @dst:53 */
static size_t datagram4(uint8_t *p, const char *dst, const uint8_t *msg,
			size_t mlen)
{
	size_t n = 28 + mlen;

	memset(p, 0, 28);
	p[0] = 0x45;
	p[2] = (uint8_t)(n >> 8);
	p[3] = (uint8_t)n;
	p[8] = 64;
	p[9] = 17;
	ip4(p + 12, "10.8.0.2");
	ip4(p + 16, dst);
	p[10] = p[11] = 0;
	put16(p + 10, fold(sum16(0, p, 20)));
	put16(p + 20, CLIENT_PORT);
	put16(p + 22, 53);
	put16(p + 24, (uint16_t)(8 + mlen));
	memcpy(p + 28, msg, mlen);
	put16(p + 26, fold(sum16(sum16(0, p + 12, 8) + 17 + 8 + (uint32_t)mlen,
				 p + 20, 8 + mlen)));
	return n;
}

/* Run the context until a packet comes out or 200 ms pass */
static void pump(int before)
{
	for (int i = 0; i < 20 && nrx == before; i++) {
		struct pollfd pfd = { .fd = ldco_get_fd(dco),
				      .events = POLLIN };

		if (poll(&pfd, 1, 10) > 0)
			ldco_process_events(dco);
	}
}

/* Hand a query for @name to resolver @dst in; whether a reply came out */
static bool ask(const char *dst, const char *name)
{
	uint8_t m[300], p[400];
	size_t mlen = query(m, name);
	size_t n = datagram4(p, dst, m, mlen);
	int before = nrx;

	CHECK(ldco_userspace_tx(p, n) == 0);
	pump(before);
	return nrx > before;
}

/* The reply that came out: from @from:53 to the client, @rcode */
static bool reply_is(const char *from, int rcode)
{
	uint8_t a[4];

	ip4(a, from);
	return rx_len > 40 && csums_ok(rx_pkt, rx_len) &&
	       !memcmp(rx_pkt + 12, a, 4) && be16(rx_pkt + 20) == 53 &&
	       be16(rx_pkt + 22) == CLIENT_PORT && be16(rx_pkt + 28) == QID &&
	       (rx_pkt[30] & 0x80) && (rx_pkt[31] & 0x0f) == rcode;
}

/* ------------------------------------------------------------------ */

/* One record for all names needs nothing: the system takes it as it is */
static void test_off_one_record(void)
{
	struct uvpn_netset want;

	uvpn_set_platform_ops(&scoped_ops);
	tunnel();
	dns("10.8.0.53", NULL, NULL, NULL);
	want = s;
	splitdns_fit(dco, &s);
	CHECK(!g.on);
	CHECK(netset_equal(&s, &want));

	/* nor one for some names on a device that scopes DNS */
	tunnel();
	dns("10.8.0.53", NULL, "corp.example", NULL);
	want = s;
	splitdns_fit(dco, &s);
	CHECK(!g.on);
	CHECK(netset_equal(&s, &want));
}

/* Two records: one, for all names, from A; the filter answers */
static void test_on_two_records(void)
{
	uvpn_set_platform_ops(&scoped_ops);
	tunnel();
	dns("10.8.0.53", "fd00:8::53", NULL, NULL);
	dns("fd00:8::54", NULL, "corp.example", NULL);
	splitdns_fit(dco, &s);
	CHECK(g.on);
	CHECK_LOG("uvpn: split DNS over 2 records\n");
	CHECK(g.ds.unmatched == DNSSPLIT_ASK_A);
	CHECK(s.ndns == 1);
	CHECK(s.dns[0].nservers == 2);
	CHECK(server_is(&s.dns[0], 0, AF_INET, "10.8.0.53"));
	CHECK(server_is(&s.dns[0], 1, AF_INET6, "fd00:8::53"));
	CHECK(s.dns[0].ndomains == 0);
	CHECK(netset_check(&s, errbuf, sizeof(errbuf)) == 0);

	/* the corp record has no IPv4 server: SERVFAIL from A */
	CHECK(ask("10.8.0.53", "www.corp.example"));
	CHECK(reply_is("10.8.0.53", 2));
	/* another name goes on to A, which no peer takes */
	CHECK(!ask("10.8.0.53", "www.example.org"));
	CHECK(nout == 0);
}

/* The same records again keep the queries in flight */
static void test_same_records(void)
{
	uvpn_set_platform_ops(&scoped_ops);
	tunnel();
	dns("10.8.0.53", NULL, NULL, NULL);
	dns("10.8.0.54", NULL, "corp.example", NULL);
	splitdns_fit(dco, &s);
	CHECK(g.on);
	g.ds.next_id = 77;
	g.ds.flow[0].t = 123; /* a query in flight */
	unit_log_reset();

	tunnel();
	dns("10.8.0.53", NULL, NULL, NULL);
	dns("10.8.0.54", NULL, "corp.example", NULL);
	splitdns_fit(dco, &s);
	CHECK(g.ds.flow[0].t == 123);
	CHECK(!unit_log_has("split DNS over"));
	CHECK(s.ndns == 1);

	/* other ones start over */
	tunnel();
	dns("10.8.0.53", NULL, NULL, NULL);
	dns("10.8.0.55", NULL, "corp.example", NULL);
	splitdns_fit(dco, &s);
	CHECK(g.ds.flow[0].t == 0);
	CHECK(g.ds.next_id == 77); /* ids go on */
	CHECK_LOG("uvpn: split DNS over 2 records\n");
}

/* With no record for all names, the system sends A their domains, each
 * once, NETSET_MAX_DNS_DOMAINS at most
 */
static void test_view_domains(void)
{
	static const char *const many[] = { "a.example", "b.example",
					    "c.example", "d.example",
					    "e.example", "f.example" };
	static const char *const more[] = { "b.example", "g.example",
					    "h.example", "i.example",
					    "j.example" };
	const char *srv54[] = { "10.8.0.54" }, *srv55[] = { "10.8.0.55" };

	uvpn_set_platform_ops(&scoped_ops);
	tunnel();
	dns("10.8.0.54", NULL, "corp.example", "vpn.example");
	dns("10.8.0.55", NULL, "lab.example", "corp.example");
	splitdns_fit(dco, &s);
	CHECK(g.on);
	CHECK(s.ndns == 1);
	CHECK(server_is(&s.dns[0], 0, AF_INET, "10.8.0.54"));
	CHECK(s.dns[0].nservers == 1);
	CHECK(s.dns[0].ndomains == 3);
	CHECK(!strcmp(s.dns[0].domains[0], "corp.example"));
	CHECK(!strcmp(s.dns[0].domains[1], "vpn.example"));
	CHECK(!strcmp(s.dns[0].domains[2], "lab.example"));
	CHECK(!s.dns_block);
	CHECK(netset_check(&s, errbuf, sizeof(errbuf)) == 0);

	/* ten domains: the first eight */
	unit_log_reset();
	tunnel();
	CHECK(netset_add_dns(&s, srv54, 1, many, 6) == 0);
	CHECK(netset_add_dns(&s, srv55, 1, more, 5) == 0);
	splitdns_fit(dco, &s);
	CHECK(s.ndns == 1);
	CHECK(s.dns[0].ndomains == NETSET_MAX_DNS_DOMAINS);
	CHECK(!strcmp(s.dns[0].domains[5], "f.example"));
	CHECK(!strcmp(s.dns[0].domains[6], "g.example"));
	CHECK(!strcmp(s.dns[0].domains[7], "h.example"));
	CHECK_LOG("more than 8 domains");
	CHECK(netset_check(&s, errbuf, sizeof(errbuf)) == 0);
}

/* A4 and A6 from the record for all names, the DNS block kept */
static void test_view_servers(void)
{
	uvpn_set_platform_ops(&scoped_ops);
	tunnel();
	dns("10.8.0.54", "fd00:8::54", "corp.example", NULL);
	dns("10.8.0.53", "fd00:8::53", NULL, NULL);
	s.dns_block = true;
	splitdns_fit(dco, &s);
	CHECK(g.on);
	CHECK(s.ndns == 1);
	CHECK(s.dns[0].nservers == 2);
	CHECK(server_is(&s.dns[0], 0, AF_INET, "10.8.0.53"));
	CHECK(server_is(&s.dns[0], 1, AF_INET6, "fd00:8::53"));
	CHECK(s.dns[0].ndomains == 0);
	CHECK(s.dns_block);
	CHECK(netset_check(&s, errbuf, sizeof(errbuf)) == 0);

	/* none for all names: each from the first record that has one */
	tunnel();
	dns("10.8.0.54", NULL, "corp.example", NULL);
	dns("fd00:8::55", NULL, "lab.example", NULL);
	splitdns_fit(dco, &s);
	CHECK(s.ndns == 1);
	CHECK(s.dns[0].nservers == 2);
	CHECK(server_is(&s.dns[0], 0, AF_INET, "10.8.0.54"));
	CHECK(server_is(&s.dns[0], 1, AF_INET6, "fd00:8::55"));
	CHECK(s.dns[0].ndomains == 2);
	CHECK(netset_check(&s, errbuf, sizeof(errbuf)) == 0);
}

/* A device that cannot scope DNS: one record for some names is enough,
 * and the names it does not hold are resolved outside
 */
static void test_outside(void)
{
	uint8_t m[300], ans[300];
	size_t qlen;
	int before;

	uvpn_set_platform_ops(&outside_ops);
	tunnel();
	dns("10.8.0.54", NULL, "corp.example", NULL);
	splitdns_fit(dco, &s);
	CHECK(g.on);
	CHECK(g.ds.unmatched == DNSSPLIT_ASK_OUTSIDE);
	CHECK(s.ndns == 1);
	CHECK(server_is(&s.dns[0], 0, AF_INET, "10.8.0.54"));
	CHECK(s.dns[0].ndomains == 1);
	CHECK(netset_check(&s, errbuf, sizeof(errbuf)) == 0);

	CHECK(splitdns_wake() >= 0);
	nout = 0;
	CHECK(!ask("10.8.0.54", "www.example.org"));
	qlen = query(m, "www.example.org");
	CHECK(nout == 1 && out_len == qlen && !memcmp(out_q, m, qlen));

	/* its answer comes back from A */
	memcpy(ans, m, qlen);
	ans[2] = 0x81;
	ans[3] = 0x80;
	CHECK(uvpn_dns_answer(out_id, ans, qlen) == 0);
	struct pollfd pfd = { .fd = splitdns_wake(), .events = POLLIN };

	CHECK(poll(&pfd, 1, 0) == 1);
	before = nrx;
	splitdns_take(dco);
	CHECK(nrx == before + 1);
	CHECK(reply_is("10.8.0.54", 0));
	CHECK(rx_len == 28 + qlen && !memcmp(rx_pkt + 28, ans, qlen));
	CHECK(poll(&pfd, 1, 0) == 0);

	/* once */
	CHECK(uvpn_dns_answer(out_id, ans, qlen) == 0);
	splitdns_take(dco);
	CHECK(nrx == before + 1);

	/* too short to be one, and too many waiting */
	CHECK(uvpn_dns_answer(out_id, ans, 11) == -1);
	CHECK(uvpn_dns_answer(out_id, NULL, qlen) == -1);
	for (int i = 0; i < MAX_ANSWERS; i++)
		CHECK(uvpn_dns_answer(1000 + (uint32_t)i, ans, qlen) == 0);
	CHECK(uvpn_dns_answer(2000, ans, qlen) == -1);
	splitdns_take(dco);
	CHECK(nrx == before + 1);
	CHECK(uvpn_dns_answer(2000, ans, qlen) == 0);
	splitdns_take(dco);

	/* a name the record holds is no business of outside */
	nout = 0;
	CHECK(!ask("10.8.0.54", "www.corp.example"));
	CHECK(nout == 0);

	/* after the run, none is taken */
	splitdns_stop();
	CHECK(!g.on);
	CHECK(uvpn_dns_answer(1, ans, qlen) == -1);
}

/* Off again: the filter goes, and the records stay as they are */
static void test_off_again(void)
{
	struct uvpn_netset want;

	uvpn_set_platform_ops(&scoped_ops);
	tunnel();
	dns("10.8.0.53", NULL, NULL, NULL);
	dns("fd00:8::54", NULL, "corp.example", NULL);
	splitdns_fit(dco, &s);
	CHECK(g.on);
	CHECK(ask("10.8.0.53", "www.corp.example"));

	/* uvpn's own device, for which ip(8) sets each record */
	uvpn_set_platform_ops(NULL);
	tunnel();
	dns("10.8.0.53", NULL, NULL, NULL);
	dns("fd00:8::54", NULL, "corp.example", NULL);
	want = s;
	unit_log_reset();
	splitdns_fit(dco, &s);
	CHECK(!g.on);
	CHECK_LOG("uvpn: split DNS off\n");
	CHECK(netset_equal(&s, &want));
	CHECK(!ask("10.8.0.53", "www.corp.example"));

	/* none at all */
	uvpn_set_platform_ops(&scoped_ops);
	tunnel();
	splitdns_fit(dco, &s);
	CHECK(!g.on);
	CHECK(s.ndns == 0);
}

int main(void)
{
	struct ldco_callbacks cbs = { 0 };

	unit_init();
	setenv("LIBDCO_BACKEND", "userspace", 1);
	ldco_userspace_set_packet_io(&pkt_io, NULL);
	dco = ldco_new("sdtest0", LDCO_MODE_MP, &cbs, NULL);
	if (!dco) {
		perror("ldco_new");
		return 2;
	}

	RUN(test_off_one_record);
	RUN(test_on_two_records);
	RUN(test_same_records);
	RUN(test_view_domains);
	RUN(test_view_servers);
	RUN(test_outside);
	RUN(test_off_again);

	splitdns_stop();
	ldco_free(dco);
	return unit_done();
}

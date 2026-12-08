// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn: platform operations on Windows: the IP Helper API
 *
 * What platform.c does with ip(8) on Linux, done here on the ovpn-dco
 * adapter libdco opened, which is named by its friendly name
 * (ldco_get_ifname()): addresses with CreateUnicastIpAddressEntry(),
 * routes with CreateIpForwardEntry2().  DNS and redirect-gateway change
 * the whole system: uvpn-service applies them when it runs uvpn as its
 * helper (docs/PRIVSEP.md); without one, they are logged and ignored, as
 * on Linux.
 *
 * The adapter has no link layer, and ovpn-dco-win picks the peer for a
 * packet itself, by the peer's VPN address or an iroute (ldco_route_add()).
 * A route's gateway still matters, for the source address: Windows has no
 * per-route source, but prefers the address on the next hop's subnet.  A
 * client of two servers holds an address from each on the adapter, and a
 * server drops a packet whose source is the other server's address.  So a
 * route with a gateway (a pushed route, via the server's VPN address) goes
 * through it; one without is on-link.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#include "compat.h"

#include <iphlpapi.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "log.h"
#include "netset.h"
#include "platform_win.h"

static void adapter_flush(const NET_LUID *luid);

/* The adapter named @ifname, looked up once and cleared then
 * (adapter_flush()): renamed later, it stays the one in use
 */
static int adapter_luid(const char *ifname, NET_LUID *luid)
{
	static char used_name[NDIS_IF_MAX_STRING_SIZE + 1];
	static NET_LUID used;
	WCHAR name[NDIS_IF_MAX_STRING_SIZE + 1];

	if (used_name[0] && !strcmp(used_name, ifname)) {
		*luid = used;
		return 0;
	}
	if (!MultiByteToWideChar(CP_UTF8, 0, ifname, -1, name,
				 ARRAYSIZE(name)) ||
	    ConvertInterfaceAliasToLuid(name, luid) != NO_ERROR) {
		logmsg("uvpn: no adapter \"%s\"\n", ifname);
		return -1;
	}
	adapter_flush(luid);
	used = *luid;
	snprintf(used_name, sizeof(used_name), "%s", ifname);
	return 0;
}

/* @ip as the IP Helper API takes it */
static void sockaddr_of(const struct netset_ip *ip, SOCKADDR_INET *a)
{
	memset(a, 0, sizeof(*a));
	a->si_family = (ADDRESS_FAMILY)ip->fam;
	if (ip->fam == AF_INET)
		memcpy(&a->Ipv4.sin_addr, ip->b, 4);
	else
		memcpy(&a->Ipv6.sin6_addr, ip->b, 16);
}

static int failed(const char *what, const struct netset_ip *ip, int prefix,
		  const char *ifname, DWORD err)
{
	char s[NETSET_ADDRLEN];

	logmsg("uvpn: failed: %s %s/%d on \"%s\" (error %lu)\n", what,
	       netset_ip_str(ip, s), prefix, ifname, (unsigned long)err);
	return -1;
}

/* ------------------------------------------------------------------ */
/* Link and addresses                                                   */
/* ------------------------------------------------------------------ */

/*
 * On Linux the ovpn interface dies with the process, and its addresses
 * and routes with it.  A Windows adapter stays, keeping what a previous
 * run that did not exit cleanly configured.  Only one process at a time
 * can hold the adapter, so whatever was configured by hand on it is stale:
 * remove it.
 */
static void adapter_flush(const NET_LUID *luid)
{
	MIB_UNICASTIPADDRESS_TABLE *addrs;
	MIB_IPFORWARD_TABLE2 *routes;

	if (GetIpForwardTable2(AF_UNSPEC, &routes) == NO_ERROR) {
		for (ULONG i = 0; i < routes->NumEntries; i++) {
			MIB_IPFORWARD_ROW2 *r = &routes->Table[i];

			if (r->InterfaceLuid.Value == luid->Value &&
			    r->Protocol == MIB_IPPROTO_NETMGMT)
				DeleteIpForwardEntry2(r);
		}
		FreeMibTable(routes);
	}
	if (GetUnicastIpAddressTable(AF_UNSPEC, &addrs) == NO_ERROR) {
		for (ULONG i = 0; i < addrs->NumEntries; i++) {
			MIB_UNICASTIPADDRESS_ROW *a = &addrs->Table[i];

			if (a->InterfaceLuid.Value == luid->Value &&
			    a->PrefixOrigin == IpPrefixOriginManual)
				DeleteUnicastIpAddressEntry(a);
		}
		FreeMibTable(addrs);
	}
}

int win_link_up(const char *ifname)
{
	NET_LUID luid;

	/* up from the moment libdco opened it: only check that it exists */
	return adapter_luid(ifname, &luid);
}

/* Is @err a delete's "there was none"? */
static bool gone(DWORD err)
{
	return err == ERROR_NOT_FOUND || err == ERROR_FILE_NOT_FOUND;
}

/* The adapter is uvpn's alone: what is there is a stale run's, taken
 * over; an address keeps its key, the IP, with a new prefix
 */
int win_addr(void *ifname, enum netset_op op, const struct netset_addr *a)
{
	MIB_UNICASTIPADDRESS_ROW row;
	DWORD err;

	InitializeUnicastIpAddressEntry(&row);
	if (adapter_luid(ifname, &row.InterfaceLuid) < 0)
		return -1;
	sockaddr_of(&a->ip, &row.Address);
	if (op == NETSET_REMOVE) {
		err = DeleteUnicastIpAddressEntry(&row);
		return err == NO_ERROR || gone(err) ?
			       0 :
			       failed("address del", &a->ip, a->prefix, ifname,
				      err);
	}
	row.OnLinkPrefixLength = (UINT8)a->prefix;
	err = CreateUnicastIpAddressEntry(&row);
	if (err == ERROR_OBJECT_ALREADY_EXISTS) {
		/* there already: kept if its prefix is the same, else deleted
		 * and added again, so that its on-link route follows
		 */
		MIB_UNICASTIPADDRESS_ROW old = row;

		err = GetUnicastIpAddressEntry(&old);
		if (err == NO_ERROR &&
		    old.OnLinkPrefixLength == row.OnLinkPrefixLength)
			return 0;
		err = DeleteUnicastIpAddressEntry(&row);
		if (err == NO_ERROR || gone(err))
			err = CreateUnicastIpAddressEntry(&row);
	}
	return err == NO_ERROR ? 0 :
				 failed("address add", &a->ip, a->prefix,
					ifname, err);
}

/* ------------------------------------------------------------------ */
/* Routes                                                               */
/* ------------------------------------------------------------------ */

/* Same address, of the same family? */
static bool same_addr(const SOCKADDR_INET *a, const SOCKADDR_INET *b)
{
	if (a->si_family != b->si_family)
		return false;
	return a->si_family == AF_INET ?
		       a->Ipv4.sin_addr.s_addr == b->Ipv4.sin_addr.s_addr :
		       !memcmp(&a->Ipv6.sin6_addr, &b->Ipv6.sin6_addr,
			       sizeof(a->Ipv6.sin6_addr));
}

/* Remove the routes uvpn added to @dst/@prefix on the adapter, but the one
 * through @keep (NULL: none kept)
 */
static DWORD route_del(const NET_LUID *luid, const struct netset_ip *dst,
		       int prefix, const SOCKADDR_INET *keep)
{
	MIB_IPFORWARD_TABLE2 *routes;
	SOCKADDR_INET a;
	DWORD err;

	sockaddr_of(dst, &a);
	err = GetIpForwardTable2(a.si_family, &routes);
	if (err != NO_ERROR)
		return err;
	for (ULONG i = 0; i < routes->NumEntries; i++) {
		MIB_IPFORWARD_ROW2 *r = &routes->Table[i];
		const IP_ADDRESS_PREFIX *p = &r->DestinationPrefix;

		if (r->InterfaceLuid.Value == luid->Value &&
		    r->Protocol == MIB_IPPROTO_NETMGMT &&
		    p->PrefixLength == prefix && same_addr(&p->Prefix, &a) &&
		    !(keep && same_addr(&r->NextHop, keep))) {
			err = DeleteIpForwardEntry2(r);
			if (gone(err))
				err = NO_ERROR;
			if (err != NO_ERROR)
				break;
		}
	}
	FreeMibTable(routes);
	return err;
}

/* A replace adds the route through its new next hop, then removes the old
 * one: the destination is never left without a route
 */
int win_route(void *ifname, enum netset_op op, const struct netset_route *r)
{
	MIB_IPFORWARD_ROW2 row;
	DWORD err;

	/* no per-route source on Windows: see the top of this file */
	InitializeIpForwardEntry(&row);
	if (adapter_luid(ifname, &row.InterfaceLuid) < 0)
		return -1;
	if (op == NETSET_REMOVE) {
		err = route_del(&row.InterfaceLuid, &r->dst, r->prefix, NULL);
		return err == NO_ERROR ? 0 :
					 failed("route del", &r->dst,
						r->prefix, ifname, err);
	}
	sockaddr_of(&r->dst, &row.DestinationPrefix.Prefix);
	row.DestinationPrefix.PrefixLength = (UINT8)r->prefix;
	if (r->gw.fam)
		sockaddr_of(&r->gw, &row.NextHop);
	else
		row.NextHop.si_family = (ADDRESS_FAMILY)r->dst.fam;
	row.Protocol = MIB_IPPROTO_NETMGMT;
	row.Metric = 0; /* on top of the interface metric */
	err = CreateIpForwardEntry2(&row);
	if (err != NO_ERROR && err != ERROR_OBJECT_ALREADY_EXISTS)
		return failed("route add", &r->dst, r->prefix, ifname, err);
	if (op != NETSET_REPLACE)
		return 0;
	err = route_del(&row.InterfaceLuid, &r->dst, r->prefix, &row.NextHop);
	return err == NO_ERROR ? 0 :
				 failed("route del", &r->dst, r->prefix,
					ifname, err);
}

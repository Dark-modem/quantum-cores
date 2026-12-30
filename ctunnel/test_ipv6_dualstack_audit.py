"""TW-CORE-94 reference semantics: ctunnel IPv6 / dual-stack endpoints.

Complement to TW-CORE-72 (DNS / invalid-hostname audit, PR #86). That audit
binds name resolution and hostname validity; it does not bind literal
address parsing, method-ipver vs endpoint-family selection, or bind/scope
semantics. On dev the ctunnel userspace carriers are IPv4-underlay
(NOTICE.md: UDP udp4, AF_INET raw) and MANIFEST.json ipver is v6 for only
four raw-ip kernel methods, so an IPv6 literal handed to a v4 method, or a
dual-stack hostname, has no bound behaviour today. All samples synthetic
(documentation prefixes only).
"""
import ipaddress
import unittest


class EndpointError(ValueError):
    pass


# --- 1. literal endpoint parsing -------------------------------------------
def parse_endpoint(text, *, port_required=True):
    """Strict host[:port] / [ipv6][:port] parser. Returns (ip, port, zone).

    Rejects ambiguous forms instead of guessing: bare IPv6 with a port,
    unbracketed zone ids in URI form, leading-zero / integer / hex IPv4,
    signed or zero-padded ports, whitespace and empty labels.
    """
    if not isinstance(text, str) or not text or text != text.strip():
        raise EndpointError("empty_or_whitespace")
    if any(c in text for c in " \t\r\n/@#?"):
        raise EndpointError("illegal_character")
    zone = None
    if text.startswith("["):
        end = text.find("]")
        if end < 0:
            raise EndpointError("unclosed_bracket")
        host, rest = text[1:end], text[end + 1:]
        if rest:
            if not rest.startswith(":"):
                raise EndpointError("junk_after_bracket")
            port_s = rest[1:]
        else:
            port_s = None
        if "%25" in host:  # URI-encoded zone separator is not config form
            raise EndpointError("uri_zone_form")
        if "%" in host:
            host, zone = host.split("%", 1)
            if not zone or "%" in zone:
                raise EndpointError("bad_zone")
        try:
            ip = ipaddress.IPv6Address(host)
        except ValueError:
            raise EndpointError("bad_ipv6_literal")
    else:
        if text.count(":") > 1:
            raise EndpointError("bare_ipv6_ambiguous_port")
        if ":" in text:
            host, port_s = text.rsplit(":", 1)
        else:
            host, port_s = text, None
        if "%" in host:
            raise EndpointError("zone_without_brackets")
        parts = host.split(".")
        if len(parts) != 4 or any(
                not p.isdigit() or (len(p) > 1 and p[0] == "0") or int(p) > 255
                for p in parts):
            raise EndpointError("bad_ipv4_literal")
        ip = ipaddress.IPv4Address(host)
    if port_s is None:
        if port_required:
            raise EndpointError("port_required")
        return ip, None, zone
    if (not port_s.isdigit() or (len(port_s) > 1 and port_s[0] == "0")
            or not 1 <= int(port_s) <= 65535):
        raise EndpointError("bad_port")
    # link-local without a zone is ambiguous on a multi-interface host
    if isinstance(ip, ipaddress.IPv6Address) and ip.is_link_local and not zone:
        raise EndpointError("link_local_needs_zone")
    if zone and not (isinstance(ip, ipaddress.IPv6Address) and ip.is_link_local):
        raise EndpointError("zone_only_for_link_local")
    return ip, int(port_s), zone


def canonical(ip):
    """IPv4-mapped IPv6 collapses to the IPv4 form for identity/ACL use."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def render(ip, port, zone=None):
    ip = canonical(ip)
    if isinstance(ip, ipaddress.IPv6Address):
        host = "[%s%s]" % (ip.compressed, ("%" + zone) if zone else "")
    else:
        host = str(ip)
    return "%s:%d" % (host, port)


# --- 2. method ipver vs endpoint family / dual-stack selection ------------
# MANIFEST.json on dev: ipver v6 only for ip6gre/ipip6/ip6ip6/ip6gretap
# (raw-ip, needs_port=false); every userspace carrier is v4-underlay.
V6_METHODS = {"ip6gre", "ipip6", "ip6ip6", "ip6gretap"}


def method_ipver(name):
    return 6 if name in V6_METHODS else 4


def check_method_endpoint(method, ip):
    """Fail closed before start: family must match the method's ipver.

    A v4-mapped IPv6 literal counts as IPv4 (it reaches an AF_INET socket),
    never as proof of IPv6 underlay.
    """
    fam = 4 if isinstance(canonical(ip), ipaddress.IPv4Address) else 6
    if fam != method_ipver(method):
        raise EndpointError(
            "family_mismatch: method %s is ipver v%d, endpoint is v%d"
            % (method, method_ipver(method), fam))
    return fam


def select_candidates(method, addresses, *, require_family=None):
    """Deterministic dual-stack selection for a resolved hostname.

    Keeps only addresses the method can actually use, orders IPv6 first
    when the method is v6 (Happy-Eyeballs style interleave is a dial-time
    concern; the candidate set must not silently drop a family), dedupes
    mapped forms, and refuses a silent downgrade when a family was
    explicitly required.
    """
    want = require_family or method_ipver(method)
    seen, out = set(), []
    for ip in addresses:
        c = canonical(ip)
        fam = 4 if isinstance(c, ipaddress.IPv4Address) else 6
        if fam != want or str(c) in seen:
            continue
        seen.add(str(c))
        out.append(c)
    if not out:
        raise EndpointError("no_usable_address_for_family_v%d" % want)
    return out


# --- 3. bind / scope semantics ---------------------------------------------
def check_bind(ip, *, dual_stack=False):
    """Wildcard bind must state its family explicitly.

    '::' with dual_stack=False is IPv6-only (V6ONLY); accepting mapped v4
    peers is an explicit opt-in, never an OS-default accident. Loopback
    and link-local binds are allowed but never widened to wildcard.
    """
    if isinstance(ip, ipaddress.IPv6Address) and ip.is_unspecified:
        return "dual" if dual_stack else "v6only"
    if isinstance(ip, ipaddress.IPv4Address) and ip.is_unspecified:
        if dual_stack:
            raise EndpointError("v4_wildcard_cannot_be_dual")
        return "v4only"
    if ip.is_multicast:
        raise EndpointError("multicast_bind_not_a_tunnel_endpoint")
    return "specific"


def check_peer(ip):
    if ip.is_unspecified or ip.is_multicast:
        raise EndpointError("peer_not_unicast")
    return canonical(ip)


def acl_allows(networks, ip):
    """Mapped form must not bypass a v4 allowlist (or dodge a v4 deny)."""
    c = canonical(ip)
    return any(c in net for net in networks
               if net.version == c.version)


class LiteralParsing(unittest.TestCase):
    def test_bracketed_v6_with_port(self):
        ip, port, zone = parse_endpoint("[2001:db8::1]:51820")
        self.assertEqual((str(ip), port, zone), ("2001:db8::1", 51820, None))

    def test_bare_v6_ambiguous_rejected(self):
        with self.assertRaises(EndpointError):
            parse_endpoint("2001:db8::1:51820")

    def test_link_local_needs_zone_and_zone_parsed(self):
        with self.assertRaises(EndpointError):
            parse_endpoint("[fe80::1]:51820")
        ip, port, zone = parse_endpoint("[fe80::1%eth0]:51820")
        self.assertEqual(zone, "eth0")

    def test_uri_zone_form_rejected_in_config(self):
        with self.assertRaises(EndpointError):
            parse_endpoint("[fe80::1%25eth0]:51820")

    def test_zone_on_global_rejected(self):
        with self.assertRaises(EndpointError):
            parse_endpoint("[2001:db8::1%eth0]:51820")

    def test_leading_zero_and_integer_ipv4_rejected(self):
        for bad in ("010.0.0.1:80", "2130706433:80", "0x7f000001:80",
                    "127.1:80", "192.0.2.1.5:80"):
            with self.assertRaises(EndpointError, msg=bad):
                parse_endpoint(bad)

    def test_port_edges(self):
        for bad in ("192.0.2.1:0", "192.0.2.1:65536", "192.0.2.1:+80",
                    "192.0.2.1:080", "192.0.2.1:", "192.0.2.1:-1"):
            with self.assertRaises(EndpointError, msg=bad):
                parse_endpoint(bad)
        self.assertEqual(parse_endpoint("192.0.2.1:65535")[1], 65535)

    def test_whitespace_and_userinfo_rejected(self):
        for bad in (" 192.0.2.1:80", "user@192.0.2.1:80", "[::1]junk:80"):
            with self.assertRaises(EndpointError, msg=bad):
                parse_endpoint(bad)

    def test_mapped_canonicalises_and_renders_as_v4(self):
        ip, port, _ = parse_endpoint("[::ffff:192.0.2.1]:51820")
        self.assertEqual(render(ip, port), "192.0.2.1:51820")

    def test_render_round_trip_v6(self):
        ip, port, zone = parse_endpoint("[2001:0db8:0000::0001]:443")
        self.assertEqual(render(ip, port, zone), "[2001:db8::1]:443")


class FamilySelection(unittest.TestCase):
    def test_v6_literal_to_v4_method_fails_closed(self):
        with self.assertRaises(EndpointError):
            check_method_endpoint("wireguard", ipaddress.IPv6Address("2001:db8::1"))

    def test_v4_literal_to_v6_method_fails_closed(self):
        with self.assertRaises(EndpointError):
            check_method_endpoint("ip6gre", ipaddress.IPv4Address("192.0.2.1"))

    def test_mapped_counts_as_v4_not_v6_proof(self):
        mapped = ipaddress.IPv6Address("::ffff:192.0.2.1")
        self.assertEqual(check_method_endpoint("wireguard", mapped), 4)
        with self.assertRaises(EndpointError):
            check_method_endpoint("ip6gre", mapped)

    def test_dual_stack_candidates_filtered_not_downgraded(self):
        addrs = [ipaddress.IPv4Address("192.0.2.1"),
                 ipaddress.IPv6Address("2001:db8::1"),
                 ipaddress.IPv6Address("::ffff:192.0.2.1")]
        self.assertEqual([str(a) for a in select_candidates("wireguard", addrs)],
                         ["192.0.2.1"])
        self.assertEqual([str(a) for a in select_candidates("ip6gre", addrs)],
                         ["2001:db8::1"])

    def test_required_family_absent_is_error_not_fallback(self):
        with self.assertRaises(EndpointError):
            select_candidates("ip6gre", [ipaddress.IPv4Address("192.0.2.1")],
                              require_family=6)


class BindScope(unittest.TestCase):
    def test_v6_wildcard_dual_is_explicit_opt_in(self):
        self.assertEqual(check_bind(ipaddress.IPv6Address("::")), "v6only")
        self.assertEqual(check_bind(ipaddress.IPv6Address("::"),
                                    dual_stack=True), "dual")

    def test_v4_wildcard_is_not_dual(self):
        self.assertEqual(check_bind(ipaddress.IPv4Address("0.0.0.0")), "v4only")
        with self.assertRaises(EndpointError):
            check_bind(ipaddress.IPv4Address("0.0.0.0"), dual_stack=True)

    def test_loopbacks_are_distinct_specific_binds(self):
        self.assertEqual(check_bind(ipaddress.IPv6Address("::1")), "specific")
        self.assertEqual(check_bind(ipaddress.IPv4Address("127.0.0.1")), "specific")
        self.assertNotEqual(canonical(ipaddress.IPv6Address("::1")),
                            ipaddress.IPv4Address("127.0.0.1"))

    def test_peer_must_be_unicast(self):
        for bad in ("::", "0.0.0.0", "ff02::1", "224.0.0.1"):
            with self.assertRaises(EndpointError, msg=bad):
                check_peer(ipaddress.ip_address(bad))

    def test_mapped_peer_cannot_bypass_v4_acl(self):
        nets = [ipaddress.ip_network("192.0.2.0/24")]
        self.assertTrue(acl_allows(nets, ipaddress.IPv6Address("::ffff:192.0.2.9")))
        self.assertFalse(acl_allows(nets, ipaddress.IPv6Address("::ffff:198.51.100.9")))


if __name__ == "__main__":
    unittest.main()

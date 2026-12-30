#!/usr/bin/env python3
"""DNS lookups, name server health checks, and pre/post-change comparison.

Install:   pip install dnspython        (Python 3.8+)

Examples:
  python dns-precheck.py example.com
  python dns-precheck.py -f domains.txt -r 8.8.8.8 1.1.1.1
  python dns-precheck.py example.com --save pre.json       # before the change
  python dns-precheck.py example.com --compare pre.json    # after the change

domains.txt holds one name per line; blank lines and # comments are ignored.
This script only reads DNS. It never changes a record.
Exit codes: 0 = no failures, 1 = at least one FAIL, 2 = usage or input error.
"""
import argparse
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

try:
    import dns.exception
    import dns.flags
    import dns.message
    import dns.name
    import dns.query
    import dns.rcode
    import dns.rdatatype
    import dns.resolver
except ImportError:
    sys.exit("dnspython is missing. Run: pip install dnspython")

DEFAULT_TYPES = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA"]


def active_windows_dns():
    """DNS servers of the network adapters that are connected, on Windows.

    dnspython reads every adapter's DNS servers from the registry, including
    adapters that are disconnected (old VPNs, unplugged Ethernet), and times
    out on those before it reaches a working server. Returns [] when the list
    cannot be read, so the caller keeps dnspython's own list.
    """
    if sys.platform != "win32":
        return []
    command = ("Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object {"
               " (Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex"
               " -ErrorAction SilentlyContinue).ServerAddresses }")
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True, text=True, timeout=15, check=True).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    servers = [s.strip() for s in out.splitlines() if s.strip()]
    # fec0:0:0:ffff::1-3 are Windows' unused IPv6 placeholders
    servers = [s for s in servers if not s.lower().startswith("fec0:")]
    return list(dict.fromkeys(servers))


def make_resolver(server, args):
    """Build a resolver for one server IP, or the system resolver if None."""
    res = dns.resolver.Resolver(configure=server is None)
    if server:
        res.nameservers = [server]
        res.port = args.port
    elif args.system_servers:
        res.nameservers = args.system_servers
    res.timeout = args.timeout
    res.lifetime = args.timeout * 2
    return res


def lookup(res, name, rtype):
    """Return (status, sorted values). NOERROR with no values = no such record."""
    try:
        ans = res.resolve(name, rtype, raise_on_no_answer=False, search=False)
        values = sorted(r.to_text() for r in ans.rrset) if ans.rrset else []
        return "NOERROR", values
    except dns.resolver.NXDOMAIN:
        return "NXDOMAIN", []
    except dns.resolver.NoNameservers:
        return "SERVFAIL/REFUSED", []
    except dns.exception.Timeout:
        return "TIMEOUT", []
    except (dns.exception.DNSException, OSError) as exc:
        return f"ERROR: {exc}", []


def query_ns(zone, ip, args):
    """Ask one name server directly for the zone's SOA, over UDP and TCP."""
    out = {"ip": ip, "udp": False, "tcp": False, "aa": False,
           "serial": None, "rcode": None}
    for proto, send in (("udp", dns.query.udp), ("tcp", dns.query.tcp)):
        query = dns.message.make_query(zone, "SOA")
        query.flags &= ~dns.flags.RD
        try:
            reply = send(query, ip, timeout=args.timeout, port=args.port)
        except (dns.exception.DNSException, OSError, EOFError):
            continue
        out[proto] = True
        out["rcode"] = dns.rcode.to_text(reply.rcode())
        out["aa"] = bool(reply.flags & dns.flags.AA)
        for rrset in reply.answer:
            if rrset.rdtype == dns.rdatatype.SOA:
                out["serial"] = rrset[0].serial
    return out


def check_domain(domain, args):
    """Run every check for one domain."""
    checks, records = [], {}

    def add(level, check, detail):
        checks.append({"level": level, "check": check, "detail": detail})

    # 1. Record lookups, on every resolver
    servers = args.resolver or [None]
    resolvers = {s or "system": make_resolver(s, args) for s in servers}
    for rtype in args.types:
        seen = {}
        for label, res in resolvers.items():
            status, values = lookup(res, domain, rtype)
            seen[label] = {"status": status, "values": values}
            if status != "NOERROR":
                add("FAIL", f"{rtype} lookup", f"{status} from {label}")
        records[rtype] = seen
        if len({json.dumps(v) for v in seen.values()}) > 1:
            add("WARN", f"{rtype} consistency", "resolvers gave different answers")

    # 2. Find the zone this name lives in
    res = next(iter(resolvers.values()))
    try:
        zone = dns.resolver.zone_for_name(domain, resolver=res).to_text()
    except (dns.exception.DNSException, OSError) as exc:
        add("FAIL", "zone", f"could not find the zone: {exc}")
        return {"zone": None, "records": records, "nameservers": {}, "checks": checks}

    # 3. Name server checks
    status, ns_names = lookup(res, zone, "NS")
    nameservers = {}
    if not ns_names:
        add("FAIL", "NS lookup", f"no name servers for {zone} ({status})")
    elif len(ns_names) < 2:
        add("WARN", "NS count", "only one name server, so no redundancy")
    else:
        add("PASS", "NS count", f"{len(ns_names)} name servers for {zone}")

    for ns in ns_names:
        ips = lookup(res, ns, "A")[1]
        if args.ipv6:
            ips += lookup(res, ns, "AAAA")[1]
        if not ips:
            add("FAIL", ns, "name server does not resolve to an address")
        nameservers[ns] = [query_ns(zone, ip, args) for ip in ips]
        for r in nameservers[ns]:
            who = f"{ns} ({r['ip']})"
            if not r["udp"] and not r["tcp"]:
                add("FAIL", who, "no answer on UDP or TCP")
            elif r["rcode"] != "NOERROR" or not r["aa"] or r["serial"] is None:
                add("FAIL", who, f"not authoritative for {zone} (rcode {r['rcode']})")
            elif not r["udp"] or not r["tcp"]:
                add("WARN", who, "no answer on " + ("TCP" if r["udp"] else "UDP"))
            else:
                add("PASS", who, f"authoritative, UDP and TCP ok, serial {r['serial']}")

    # 4. All servers should hold the same copy of the zone
    serials = {r["serial"] for rows in nameservers.values() for r in rows
               if r["serial"] is not None}
    if len(serials) > 1:
        add("WARN", "SOA serial", f"servers disagree: {sorted(serials)}")
    elif serials:
        add("PASS", "SOA serial", f"all answering servers at {serials.pop()}")

    return {"zone": zone, "records": records, "nameservers": nameservers,
            "checks": checks}


def compare(before, after):
    """List record differences between two runs. SOA is skipped: serials move."""
    diffs = []
    for domain in sorted(set(before) | set(after)):
        if domain not in before or domain not in after:
            where = "the saved file" if domain not in before else "this run"
            diffs.append(f"{domain}: missing from {where}")
            continue
        old, new = before[domain]["records"], after[domain]["records"]
        for rtype in sorted((set(old) & set(new)) - {"SOA"}):
            for server in sorted(set(old[rtype]) & set(new[rtype])):
                a, b = old[rtype][server], new[rtype][server]
                if a != b:
                    diffs.append(f"{domain} {rtype} via {server}: "
                                 f"{a['values'] or a['status']} -> "
                                 f"{b['values'] or b['status']}")
    return diffs


def print_report(domain, result):
    print(f"\n=== {domain}  (zone: {result['zone'] or 'unknown'}) ===")
    for rtype, seen in result["records"].items():
        for server, r in seen.items():
            shown = r["values"] or (["(none)"] if r["status"] == "NOERROR"
                                    else [r["status"]])
            for value in shown:
                print(f"  {rtype:<6} {server:<16} {value}")
    print("  Checks:")
    for c in result["checks"]:
        print(f"  [{c['level']}] {c['check']}: {c['detail']}")


def load_domains(args):
    names = list(args.domains)
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            names += [line.split("#")[0].strip() for line in fh]
    names = [n.rstrip(".").lower() for n in names if n]
    for n in names:
        dns.name.from_text(n)  # raises on a malformed name
    return list(dict.fromkeys(names))


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("domains", nargs="*", help="domains to check")
    p.add_argument("-f", "--file", help="file with one domain per line")
    p.add_argument("-r", "--resolver", nargs="+", metavar="IP",
                   help="resolver IPs to query (default: system resolver)")
    p.add_argument("-t", "--types", nargs="+", default=DEFAULT_TYPES,
                   type=str.upper, help="record types to look up")
    p.add_argument("--timeout", type=float, default=3.0, help="seconds per query")
    p.add_argument("--port", type=int, default=53, help="DNS port (default 53)")
    p.add_argument("--workers", type=int, default=10, help="domains in parallel")
    p.add_argument("--ipv6", action="store_true",
                   help="also test name servers over IPv6")
    p.add_argument("--save", metavar="FILE", help="save results as JSON")
    p.add_argument("--compare", metavar="FILE", help="compare with a saved run")
    args = p.parse_args()

    try:
        for t in args.types:
            dns.rdatatype.from_text(t)
        domains = load_domains(args)
        before = None
        if args.compare:
            with open(args.compare, encoding="utf-8") as fh:
                before = json.load(fh)
    except (OSError, ValueError, dns.exception.DNSException) as exc:
        print(f"Input error: {exc}", file=sys.stderr)
        return 2
    if not domains:
        p.error("give at least one domain, or use -f FILE")

    args.system_servers = [] if args.resolver else active_windows_dns()
    if args.system_servers:
        print("System DNS servers (connected adapters): "
              + ", ".join(args.system_servers))

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        results = dict(zip(domains, pool.map(lambda d: check_domain(d, args), domains)))

    for domain, result in results.items():
        print_report(domain, result)

    if args.save:
        with open(args.save, "w", encoding="utf-8") as fh:
            json.dump(results, fh, indent=2)
        print(f"\nSaved to {args.save}")

    if before is not None:
        diffs = compare(before, results)
        print(f"\n=== Changes since {args.compare} ===")
        print("\n".join(f"  {d}" for d in diffs) or "  none")

    levels = [c["level"] for r in results.values() for c in r["checks"]]
    print(f"\nSummary: {len(domains)} domain(s), {levels.count('PASS')} pass, "
          f"{levels.count('WARN')} warn, {levels.count('FAIL')} fail")
    return 1 if "FAIL" in levels else 0


if __name__ == "__main__":
    sys.exit(main())
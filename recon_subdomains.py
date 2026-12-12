#!/usr/bin/env python3
"""recon-subdomains — passive subdomain enumeration for bug bounty recon.

Two modes:
  enum   Ask crt.sh (certificate transparency logs) which subdomains
         have ever appeared on a TLS certificate for the domain.
         Fully passive: the target never sees a packet from you.
  brute  Try a small built-in wordlist of common labels
         (www, api, dev, staging, ...) and report the ones that
         resolve in DNS. Light-touch, rate-limited by default.

Responsible use: only enumerate domains you are authorized to test —
your own, or inside a bug bounty / pentest scope. See README.md.

Examples:
    python3 recon_subdomains.py enum example.com
    python3 recon_subdomains.py enum example.com --resolve --json
    python3 recon_subdomains.py brute example.com --out found.txt
"""

from __future__ import annotations

import argparse
import json
import socket
import sys
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

WARNING = ("[!] Only enumerate domains you are authorized to test "
           "(your own, or inside a bug bounty / pentest scope).")

# Common subdomain labels. Deliberately small: this is a quick first
# pass, not a replacement for a real wordlist + resolver setup.
WORDLIST = [
    "www", "api", "dev", "staging", "stage", "test", "testing", "qa",
    "uat", "preprod", "beta", "alpha", "demo", "sandbox", "admin",
    "portal", "dashboard", "app", "apps", "mobile", "m", "web",
    "mail", "smtp", "imap", "pop", "webmail", "mx", "ns1", "ns2",
    "vpn", "remote", "gateway", "proxy", "cdn", "static", "assets",
    "media", "images", "img", "files", "upload", "uploads", "download",
    "ftp", "sftp", "ssh", "git", "gitlab", "github", "jenkins", "ci",
    "jira", "confluence", "wiki", "docs", "support", "help", "status",
    "blog", "shop", "store", "pay", "payment", "billing", "auth",
    "login", "sso", "oauth", "internal", "intranet", "corp", "db",
    "database", "mysql", "redis", "elastic", "kibana", "grafana",
    "monitor", "metrics", "analytics", "backup", "old", "new", "v1",
    "v2", "api-v1", "api-v2", "rest", "graphql", "ws", "socket",
]


def normalize_domain(domain: str) -> str:
    """Lowercase, strip scheme/path/trailing dot from a domain input."""
    domain = domain.strip().lower()
    if "://" in domain:
        domain = domain.split("://", 1)[1]
    domain = domain.split("/", 1)[0].split(":", 1)[0]
    return domain.rstrip(".")


def parse_crtsh(payload: list[dict], domain: str) -> list[str]:
    """Extract sorted unique in-scope subdomains from crt.sh JSON.

    Each entry's name_value may contain several newline-separated
    names, including wildcards (*.example.com). Wildcards are kept
    as their base name; names outside the target domain are dropped.
    """
    domain = normalize_domain(domain)
    found: set[str] = set()
    for entry in payload:
        names = str(entry.get("name_value", "")).splitlines()
        common = entry.get("common_name")
        if common:
            names.append(str(common))
        for name in names:
            name = name.strip().lower().rstrip(".")
            if name.startswith("*."):
                name = name[2:]
            if not name or "@" in name or " " in name:
                continue
            if name == domain or name.endswith("." + domain):
                found.add(name)
    return sorted(found)


def fetch_crtsh(domain: str, timeout: int = 30) -> list[dict]:
    """Query the crt.sh JSON API for %.domain certificates."""
    query = urllib.parse.quote(f"%.{domain}")
    url = f"https://crt.sh/?q={query}&output=json"
    request = urllib.request.Request(
        url, headers={"User-Agent": "recon-subdomains (authorized recon)"})
    with urllib.request.urlopen(request, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def resolve(name: str) -> str | None:
    """Return the IPv4 address for a name, or None if it doesn't resolve."""
    try:
        return socket.gethostbyname(name)
    except (socket.gaierror, UnicodeError):
        return None


def brute_force(domain: str, words: list[str] | None = None,
                workers: int = 20, delay: float = 0.05,
                resolver=resolve) -> list[tuple[str, str]]:
    """Try wordlist labels under domain; return [(name, ip)] that resolve.

    `delay` is slept between submissions to stay polite to DNS
    infrastructure. `resolver` is injectable for tests.
    """
    domain = normalize_domain(domain)
    candidates = [f"{word}.{domain}" for word in (words or WORDLIST)]

    def check(name: str) -> tuple[str, str] | None:
        ip = resolver(name)
        return (name, ip) if ip else None

    results: list[tuple[str, str]] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = []
        for name in candidates:
            futures.append(pool.submit(check, name))
            if delay:
                time.sleep(delay)
        for future in futures:
            hit = future.result()
            if hit:
                results.append(hit)
    return sorted(results)


def format_results(rows: list[dict], as_json: bool) -> str:
    """Rows are dicts with 'name' and optional 'ip'. Pure, for tests."""
    if as_json:
        return json.dumps(rows, indent=2)
    lines = []
    for row in rows:
        lines.append(f"{row['name']}\t{row['ip']}" if row.get("ip")
                     else row["name"])
    return "\n".join(lines)


def emit(rows: list[dict], as_json: bool, out: str | None) -> None:
    text = format_results(rows, as_json)
    if text:
        print(text)
    if out:
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(text + ("\n" if text else ""))
        print(f"[+] Wrote {len(rows)} result(s) to {out}", file=sys.stderr)


def cmd_enum(args) -> int:
    domain = normalize_domain(args.domain)
    print(WARNING, file=sys.stderr)
    print(f"[*] Querying crt.sh for %.{domain} ...", file=sys.stderr)
    try:
        payload = fetch_crtsh(domain)
    except Exception as exc:  # network, HTTP, bad JSON
        print(f"Error: crt.sh query failed: {exc}", file=sys.stderr)
        return 1
    names = parse_crtsh(payload, domain)
    rows = []
    for name in names:
        row = {"name": name}
        if args.resolve:
            row["ip"] = resolve(name)
        rows.append(row)
    print(f"[+] {len(rows)} unique subdomain(s) from certificate logs",
          file=sys.stderr)
    emit(rows, args.json, args.out)
    return 0


def cmd_brute(args) -> int:
    domain = normalize_domain(args.domain)
    print(WARNING, file=sys.stderr)
    print(f"[*] Trying {len(WORDLIST)} common labels under {domain} "
          f"(workers={args.workers}, delay={args.delay}s) ...",
          file=sys.stderr)
    hits = brute_force(domain, workers=args.workers, delay=args.delay)
    rows = [{"name": name, "ip": ip} for name, ip in hits]
    print(f"[+] {len(rows)} resolving subdomain(s)", file=sys.stderr)
    emit(rows, args.json, args.out)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="recon-subdomains",
        description="Passive subdomain enumeration for authorized recon.")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("enum", help="enumerate via crt.sh certificate logs (passive)")
    p.add_argument("domain")
    p.add_argument("--resolve", action="store_true",
                   help="also resolve each name to an IP")
    p.add_argument("--json", action="store_true", help="output JSON")
    p.add_argument("--out", help="also save results to this file")
    p.set_defaults(func=cmd_enum)

    p = sub.add_parser("brute", help="try a small built-in wordlist via DNS")
    p.add_argument("domain")
    p.add_argument("--workers", type=int, default=20)
    p.add_argument("--delay", type=float, default=0.05,
                   help="seconds between DNS queries (default 0.05)")
    p.add_argument("--json", action="store_true", help="output JSON")
    p.add_argument("--out", help="also save results to this file")
    p.set_defaults(func=cmd_brute)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

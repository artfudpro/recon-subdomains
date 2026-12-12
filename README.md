# recon-subdomains

Passive subdomain enumeration for bug bounty recon — Python standard
library only, no API keys.

- **`enum`** asks [crt.sh](https://crt.sh) (certificate transparency
  logs) which subdomains have ever appeared on a TLS certificate for
  the domain. Fully passive: the target never sees a packet from you.
- **`brute`** tries a small built-in wordlist of common labels
  (`www`, `api`, `dev`, `staging`, `admin`, `mail`, `vpn`, …) and
  reports the ones that resolve in DNS. Rate-limited by default.

## Usage

```bash
git clone https://github.com/artfudpro/recon-subdomains.git
cd recon-subdomains

# Passive enumeration from certificate logs
python3 recon_subdomains.py enum example.com

# Also resolve each name, JSON output, save to file
python3 recon_subdomains.py enum example.com --resolve --json --out subs.json

# Quick wordlist pass (DNS lookups, polite delay)
python3 recon_subdomains.py brute example.com --out found.txt
python3 recon_subdomains.py brute example.com --workers 10 --delay 0.2
```

## How it works

`enum` queries `https://crt.sh/?q=%.<domain>&output=json`, parses
every `name_value` / `common_name`, collapses wildcards
(`*.example.com` → `example.com`), drops out-of-scope names, and
dedupes. `--resolve` adds an A-record lookup per name.

`brute` resolves `<label>.<domain>` for each wordlist label with a
thread pool and a small delay between queries, reporting only names
that resolve.

## Responsible use

Only enumerate domains you are **authorized to test** — your own, or
inside a bug bounty / pentest scope. `enum` is passive, but `brute`
sends real DNS queries; keep the delay reasonable and don't hammer
infrastructure that isn't yours to test. Finding a subdomain is
recon, not permission to attack it — stay inside the program's rules.

## Honest limits

- crt.sh only knows subdomains that have appeared on public TLS
  certificates; internal or never-certified names won't show up.
- The built-in wordlist (~90 labels) is a quick first pass, not a
  replacement for a large wordlist + dedicated resolver setup.
- Resolution uses your system resolver; wildcard DNS can produce
  false positives in `brute` mode — sanity-check surprising hits.

## Tests

No network needed (crt.sh parsing and brute logic are tested with
fixtures/fakes):

```bash
python3 -m unittest -v
```

## 🇮🇩 Bahasa Indonesia

Tools enumerasi subdomain pasif buat recon bug bounty: `enum`
mengambil daftar subdomain dari log sertifikat crt.sh (target tidak
merasakan apa-apa), `brute` mencoba wordlist label umum lewat DNS
dengan rate limit sopan. **Hanya untuk domain yang kamu punya izin
mengujinya** — milikmu sendiri atau di dalam scope bug bounty.
Batasan jujurnya: crt.sh hanya tahu subdomain yang pernah muncul di
sertifikat publik, dan wordlist bawaannya kecil buat pass pertama saja.

## Requirements

Python 3.10+, standard library only.

## License

MIT — see [LICENSE](LICENSE).

# Phoenix IP Radar

**Automated daily malicious-IP intelligence aggregator for defenders.**

Phoenix IP Radar collects four public threat-intelligence feeds, extracts globally routable IPv4 indicators, validates and deduplicates them, filters allowlisted infrastructure, and publishes clean, transparent blocklists that can be consumed by firewalls, SIEMs (Wazuh), SOAR/CTI platforms (OpenCTI/Shuffle), or scripts.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Threat Intel](https://img.shields.io/badge/Category-Threat%20Intelligence-red.svg)](#)
[![Updated](https://img.shields.io/badge/Updates-2x%20daily%20randomized-green.svg)](#)

> **Last refresh:** `2026-12-30 15:06 UTC`
> **Unique malicious IPv4:** **23632** (previous: 23356)
> **Last change:** +277 / −1

## Why this project exists

SOC teams often need a clean blocklist *right now*. Public feeds are useful, but they arrive in different formats, contain ports, domains, duplicates and occasional local/reserved addresses. Phoenix IP Radar solves that:

- **Aggregates** four independent public sources into one normalized feed.
- **Normalizes** plain IP lines, `IP:port`, and CSV rows into pure IPv4 addresses.
- **Validates** every address with Python `ipaddress` and keeps only globally routable IPv4.
- **Filters** private, loopback, link-local, multicast, reserved, documentation and allowlisted networks (our own SOC infrastructure, public DNS resolvers).
- **Deduplicates** and traces every IP back to its source(s).
- **Publishes** ready-to-use blocklists, statistics, source-overlap analysis and change tracking every run.
- **Runs unattended** twice per day with randomized timing on a VPS using systemd.

## Sources

| Source ID | Upstream source | Status | Unique IPs | Last change |
|---|---|---|---:|---:|
| `rasmuswiegman-public-lists` | [rasmuswiegman/public_lists — firewall_blocklist](https://github.com/rasmuswiegman/public_lists) | ok | 9565 | +0 / −0 |
| `csirt-knf-ai-offensive-panels` | [CSIRT KNF CTI — ai-offensive-panels](https://github.com/CSIRTKNF/CTI/tree/main/ai-offensive-panels) | ok | 7361 | +427 / −384 |
| `auss-knf-ioc-blocklist` | [auss/knf-ioc-blocklist — knf-ai-panels](https://github.com/auss/knf-ioc-blocklist) | ok | 20536 | +0 / −0 |
| `dominion2-reverse-engineering-iocs` | [dominion2/reverse-engineering-and-malware-analysis — iocs](https://github.com/dominion2/reverse-engineering-and-malware-analysis/tree/7f3a541b6f793ff7d9efaa7d21bc989eb59daf36/iocs) | ok | 1594 | +0 / −0 |

Formats handled by the updater:
- Plain IPv4 lines and `IPv4:port` lines.
- `dominion2` `indicators.csv` (only `ip`, `ip:port`, `host:port` rows).
- `dominion2` `Agentic_Offensive_Frameworks` CSV (`IP_Address` column).

Upstream repositories retain their own licences and terms. This project only provides an automated defensive normalization layer.

## Data files

| File | Description |
|---|---|
| `data/malicious_ipv4.txt` | **Main feed** — one unique malicious IPv4 per line, sorted numerically |
| `data/malicious_ipv4_cidr.txt` | Same IPs as `/32` entries for CIDR-native tools |
| `data/malicious_ipv4.csv` | CSV: `ip,source_count,sources` (which upstream feeds contain the IP) |
| `data/by-source/<source>.txt` | Per-source normalized IPv4 lists |
| `data/source_overlap.csv` | Pairwise overlap matrix between the four sources |
| `data/statistics.json` | Full run metadata: counts, status, hashes, schedule, source details |
| `data/changes.json` | Last-run added/removed counts and per-source changes |
| `data/new_ips.txt` / `data/removed_ips.txt` | IPs added/removed since the previous run |
| `data/statistics.json → files` | SHA-256 and size of each main data file |

### Generated file checksums (this run)

| File | Lines | Bytes | SHA-256 (prefix) |
|---|---:|---:|---|
| `data/malicious_ipv4.txt` | 23632 | 336,458 | `efe81578fc17d1d7…` |
| `data/malicious_ipv4_cidr.txt` | 23632 | 407,354 | `e944b39f1934115a…` |
| `data/malicious_ipv4.csv` | 23633 | 1,390,949 | `c40552cd369b73eb…` |
| `data/new_ips.txt` | 277 | 3,972 | `696fccb9e6495f0c…` |
| `data/removed_ips.txt` | 1 | 14 | `1f62bc13fe5c9e22…` |
| `data/source_overlap.csv` | 5 | 317 | `d9e44d49f1cda9b5…` |

## Source overlap

| source | `rasmuswiegman-public-lists` | `csirt-knf-ai-offensive-panels` | `auss-knf-ioc-blocklist` | `dominion2-reverse-engineering-iocs` |
|---|---:|---:|---:|---:|
| `rasmuswiegman-public-lists` | 9565 | 3134 | 7014 | 285 |
| `csirt-knf-ai-offensive-panels` | 3134 | 7361 | 7052 | 464 |
| `auss-knf-ioc-blocklist` | 7014 | 7052 | 20536 | 1282 |
| `dominion2-reverse-engineering-iocs` | 285 | 464 | 1282 | 1594 |

## How it works

```mermaid
flowchart LR
    A[GitHub source feeds] --> B[Phoenix IP Radar updater]
    B --> C[Extract IPv4 from plain / IP:port / CSV]
    C --> D[Validate with ipaddress]
    D --> E[Drop private / reserved / allowlisted]
    E --> F[Merge + deduplicate + per-source sets]
    F --> G[Write data files + statistics + README + CHANGELOG]
    G --> H[git commit + push to GitHub]
```

1. The systemd timer starts `scripts/update.py --push` twice a day.
2. The updater downloads each feed URL listed in `config/sources.json`.
3. Each parser extracts IPv4 candidates from that source's format.
4. Each candidate is validated with Python `ipaddress`; only globally routable, non-allowlisted IPv4 is kept.
5. All valid IPs are merged, deduplicated and traced back to their source sets.
6. Files are written atomically; previous IPs are compared to produce `new_ips.txt`, `removed_ips.txt`, `changes.json` and a new `CHANGELOG.md` entry.
7. If `--push` is used, the repository is committed and pushed to GitHub. If every source fails, the run aborts and **does not erase** the last good snapshot. If a single source fails, its last committed per-source list is retained as a fallback and marked in `statistics.json`.

## Update schedule

- **Frequency:** **2 times per day**
- **Window:** daily around **03:00 UTC** and **15:00 UTC**
- **Randomness:** systemd `RandomizedDelaySec=7200` adds a random offset of up to 2 hours to each run
- **Persistence:** `Persistent=true` runs missed schedules after reboot
- **Host:** VPS `VPS host` (`/opt/phoenix-ip-radar`)
- **Service:** `phoenix-ip-radar.service` → `systemctl status phoenix-ip-radar.service`
- **Timer:** `phoenix-ip-radar.timer` → `systemctl list-timers | grep phoenix`
- **Logs:** `journalctl -u phoenix-ip-radar.service -n 100` and `/var/log/phoenix-ip-radar/update.log`

The update schedule is documented in `deploy/`.

## How to use the data

### Plain firewall / Wazuh CDB list

Download the main plain list:
```bash
curl -fsSL https://raw.githubusercontent.com/kamrulx86/phoenix-ip-radar/main/data/malicious_ipv4.txt -o /var/ossec/etc/lists/phoenix-ip-radar
```
Each line is already in Wazuh CDB key format (`IP:` is optional; add `:` if your Wazuh build requires explicit empty value):
```bash
sed -i 's/$/:/' /var/ossec/etc/lists/phoenix-ip-radar
```
Register it inside `<ruleset>` in `/var/ossec/etc/ossec.conf`:
```xml
<list>etc/lists/phoenix-ip-radar</list>
```
Then reference it in a rule:
```xml
<list field="srcip" lookup="address_match_key">etc/lists/phoenix-ip-radar</list>
```
Restart `wazuh-manager` after updating the list.

### Linux firewall / ipset (example)
```bash
curl -fsSL https://raw.githubusercontent.com/kamrulx86/phoenix-ip-radar/main/data/malicious_ipv4_cidr.txt -o /tmp/phoenix.cidr
ipset create phoenix_block hash:net
ipset restore < /tmp/phoenix.cidr
iptables -I INPUT -m set --match-set phoenix_block src -j DROP
```

### CSV lookup / enrichment
Use `data/malicious_ipv4.csv` to see which upstream sources reported an IP:
```csv
ip,source_count,sources
1.2.3.4,2,auss-knf-ioc-blocklist;rasmuswiegman-public-lists
```

## Safety notes

- Aggregated blocklists can contain **false positives**. Test in monitor mode first; never block critical business IP ranges blindly.
- The private allowlist `/etc/phoenix-ip-radar/allowlist.txt` (not committed to git) protects our own SOC infrastructure and well-known public DNS resolvers; add your own corporate IPs/partners there before using the list on production firewalls.
- Only globally routable IPv4 is included. Private/internal ranges and reserved/documentation ranges are dropped.
- Always review `data/new_ips.txt` / `data/removed_ips.txt` after large changes.

## Repository layout

```text
phoenix-ip-radar/
├── README.md                  # this file — auto-refreshed stats and guide
├── CHANGELOG.md               # auto-appended change history
├── LICENSE                    # MIT (code only; upstream data retains its own terms)
├── config/
│   ├── sources.json           # source registry + feed URLs + parser formats
│   └── allowlist.txt          # placeholder only; real allowlist is private at /etc/phoenix-ip-radar/allowlist.txt
├── data/
│   ├── malicious_ipv4.txt     # merged unique IPv4 blocklist
│   ├── malicious_ipv4_cidr.txt
│   ├── malicious_ipv4.csv
│   ├── by-source/*.txt        # per-source normalized lists
│   ├── source_overlap.csv
│   ├── statistics.json
│   ├── changes.json
│   ├── new_ips.txt
│   └── removed_ips.txt
├── docs/                      # architecture, sources, data dictionary, deployment
├── deploy/                    # systemd service + timer + install notes
└── scripts/
    └── update.py              # updater + publisher
```

## Local/manual usage

```bash
python3 scripts/update.py            # refresh files locally, no commit
python3 scripts/update.py --push     # refresh, commit and push to GitHub
```

## Disclaimer

This project is a defensive aggregation tool. It does not guarantee the accuracy, completeness or legality of upstream feeds. Use at your own risk and follow your organization's acceptable-use and change-control policies.

---

*Maintained by **Kamrul Hassan** — The Team Phoenix Group.*

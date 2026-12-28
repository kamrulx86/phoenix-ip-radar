# Sources — Phoenix IP Radar

| # | Source ID | Upstream | Format used | Notes |
|---|---|---|---|---|
| 1 | `rasmuswiegman-public-lists` | https://github.com/rasmuswiegman/public_lists | `firewall_blocklist.txt` (plain IPv4 lines) | Public firewall blocklist |
| 2 | `csirt-knf-ai-offensive-panels` | https://github.com/CSIRTKNF/CTI/tree/main/ai-offensive-panels | `Current/IP` + `Current/IP_PORT` | CSIRT KNF AI-assisted offensive panel infrastructure; ports stripped |
| 3 | `auss-knf-ioc-blocklist` | https://github.com/auss/knf-ioc-blocklist | `knf-ai-panels.txt` (plain IPv4 lines) | Daily derivative of CSIRT KNF feed; upstream removes Cloudflare/GitHub/resolvers, canary `198.51.100.1` is also filtered by our allowlist |
| 4 | `dominion2-reverse-engineering-iocs` | https://github.com/dominion2/reverse-engineering-and-malware-analysis/tree/7f3a541b6f793ff7d9efaa7d21bc989eb59daf36/iocs | `indicators.csv` (`ip`/`ip:port`/`host:port` rows) + `Agentic_Offensive_Frameworks/all_agentic_offensive_frameworks_active_iocs.csv` (`IP_Address` column) | Malware analysis IOC dataset (pinned commit as provided) |

## Why these sources are combined

Each feed catches different malicious infrastructure. Combining them increases coverage and the per-IP source count (`data/malicious_ipv4.csv`) gives analysts a quick confidence signal: an IP seen in multiple independent feeds has stronger corroboration than one seen in a single feed.

## Upstream terms

Each upstream repository retains its own license and terms of use. Phoenix IP Radar does not claim ownership of upstream data; it only normalizes and republishes a filtered defensive view with source attribution and links. Review upstream terms before commercial redistribution.

## Adding or changing a source

1. Copy the direct raw URL (not the GitHub HTML page URL) and decide the parser format:
   - `plain_ip_lines`
   - `ip_port_lines`
   - `dominion_indicators_csv`
   - `csv_column_ip` (with `"column": "<Header>"`)
2. Add an entry to `config/sources.json` under `sources` with a new unique `id`, `name`, `repo`, `description`, and `feed_urls`.
3. If the source needs exception IPs, add them to `config/allowlist.txt`.
4. Test locally / on VPS:
   ```bash
   cd /opt/phoenix-ip-radar
   python3 scripts/update.py
   git diff --stat
   ```
5. If output looks good:
   ```bash
   python3 scripts/update.py --push
   ```

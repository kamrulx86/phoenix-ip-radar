# Data dictionary

| Field / file | Meaning |
|---|---|
| `data/malicious_ipv4.txt` | Primary output. One globally routable malicious IPv4 per line, numerically sorted. No ports, no comments. |
| `data/malicious_ipv4_cidr.txt` | Same addresses written as `a.b.c.d/32`, suitable for CIDR-native firewalls/ipset tools. |
| `data/malicious_ipv4.csv` | `ip,source_count,sources`; `sources` is a semicolon-separated list of source IDs that contain the IP. |
| `data/by-source/<source-id>.txt` | Normalized unique IPv4 list from that single source (after validation & allowlist filtering). |
| `data/new_ips.txt` | IPs present in the latest run that were not in the previous `malicious_ipv4.txt`. |
| `data/removed_ips.txt` | IPs present previously but absent in the latest run. |
| `data/changes.json` | Counts of added/removed/current/previous plus per-source add/remove/total counts. |
| `data/statistics.json → sources` | Per-source download metadata: status (`ok`, `partial`, `error`, `error-fallback`), files fetched (bytes/sha256/extracted URLs), raw items count, unique IP count, error message, fallback flag. |
| `data/statistics.json → source_overlap` | Intersection counts between every pair of source sets. |
| `data/statistics.json → files` | Lines, byte size and SHA-256 of each generated data file. |
| `data/statistics.json → generated_at_utc` | Timestamp of this snapshot in UTC. |
| `data/statistics.json → schedule` | Human-readable update schedule description. |
| `data/source_overlap.csv` | Matrix of pairwise overlap counts; diagonal equals the source's unique IP count. |
| `config/sources.json` | Source registry: IDs, repository links, descriptions, feed URLs and parser formats. |
| `config/allowlist.txt` | IPv4 addresses/networks never published; supports `#` comments and CIDR. |

## Source format adapters

| Format | Used by | Behavior |
|---|---|---|
| `plain_ip_lines` | rasmuswiegman, CSIRTKNF Current/IP, auss | One IPv4 per line; blank lines/comments ignored; any IPv4 token extracted and validated. |
| `ip_port_lines` | CSIRTKNF Current/IP_PORT | `IP:port` lines; IPv4 extracted before `:port`. |
| `dominion_indicators_csv` | dominion2 `iocs/indicators.csv` | Only rows with `type` in `ip`, `ip:port`, `host:port` are parsed from `value`. |
| `csv_column_ip` | dominion2 `Agentic_Offensive_Frameworks/all_agentic_offensive_frameworks_active_iocs.csv` | Reads the `IP_Address` column. |

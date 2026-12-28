# Architecture — Phoenix IP Radar

```text
            ┌───────────────────────────────────────────────────────┐
            │  config/sources.json + config/allowlist.txt           │
            │  (4 GitHub feeds, parser type, never-block IPs)       │
            └──────────────────────────┬────────────────────────────┘
                                       │
              systemd timer (2×/day, randomized ≤2h)
                                       │
                                       ▼
                 /opt/phoenix-ip-radar/scripts/update.py --push
                                       │
         ┌─────────────┬───────────────┼───────────────┬──────────────┐
         ▼             ▼               ▼               ▼              │
   rasmuswiegman   CSIRTKNF CTI    auss/knf        dominion2          │
   plain IP list   Current/IP      plain IP list    CSV IOCs           │
                   Current/IP_PORT                                   │
         │             │               │               │              │
         └─────────────┴───────┬───────┴───────────────┘              │
                               ▼                                      │
                 Extract IPv4 regex → ipaddress validation            │
                 drop non-global/private/reserved/documentation       │
                 drop allowlisted infrastructure/DNS resolvers        │
                               ▼                                      │
                 Merge + deduplicate + per-source sets                │
                               ▼                                      │
         data/malicious_ipv4.txt / .csv / _cidr.txt / by-source/      │
         data/statistics.json, changes.json, new/removed_ips.txt      │
         README.md (stats refreshed) + CHANGELOG.md (new entry)       │
                               ▼                                      │
                  git commit + git push origin HEAD:main ◄────────────┘
```

## Reliability rules

1. **No wipe on failure:** if every source fails or yields zero valid IPs, the run exits non-zero and leaves the repository untouched.
2. **Per-source fallback:** if one source fails, the last committed normalized list for that source is reused and marked `error-fallback` in `data/statistics.json`.
3. **Atomic writes:** every file is written to `.tmp` then renamed.
4. **Deterministic ordering:** IPv4 sorted by numeric address, sources sorted alphabetically.
5. **Traceability:** `data/malicious_ipv4.csv` stores which source(s) contain each IP; `data/source_overlap.csv` stores the full pairwise overlap matrix.
6. **Validation:** only globally routable IPv4 addresses pass; RFC1918, loopback, link-local, multicast, reserved, documentation and allowlisted ranges are excluded.
7. **Safe allowlist:** `config/allowlist.txt` protects SOC servers, public resolvers and the canary; add partner/corporate ranges before production use.

## Schedule

- systemd timer: `phoenix-ip-radar.timer`
- two `OnCalendar` entries: `03:00 UTC` and `15:00 UTC`
- `RandomizedDelaySec=7200` (0–2 h random delay each run)
- `Persistent=true`
- service: `phoenix-ip-radar.service` runs `update.py --push` as root
- working clone: `/opt/phoenix-ip-radar`, log: `/var/log/phoenix-ip-radar/update.log`, journal: `journalctl -u phoenix-ip-radar.service`

## Failure recovery

- If a run fails with network error → no data files are truncated; check the log/journal.
- If a single upstream URL changes → update `config/sources.json` and rerun manually:
  `cd /opt/phoenix-ip-radar && python3 scripts/update.py --push`.
- If GitHub push fails → inspect `gh auth status` and git credentials on the VPS; local files remain updated for the next successful run.

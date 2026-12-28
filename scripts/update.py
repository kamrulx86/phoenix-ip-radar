#!/usr/bin/env python3
"""Phoenix IP Radar — aggregate malicious IPv4 feeds into an organized GitHub snapshot.

Reads config/sources.json, downloads all feeds, extracts globally routable IPv4
addresses (dropping allowlisted/private/reserved IPs), deduplicates, writes the
data files + README + CHANGELOG, and optionally commits and pushes to GitHub.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import ipaddress
import json
import logging
import os
import re
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
BY_SOURCE = DATA / "by-source"
CONFIG_PATH = ROOT / "config" / "sources.json"
ALLOWLIST_PATH = Path(os.environ.get("ALLOWLIST_PATH", "/etc/phoenix-ip-radar/allowlist.txt"))
TEMPLATE_PATH = ROOT / "docs" / "README.template.md"
LOG_PATH = Path("/var/log/phoenix-ip-radar/update.log")
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
UA = "Phoenix-IP-Radar/1.0 (+https://github.com/kamrulx86/phoenix-ip-radar)"


def setup_logging() -> logging.Logger:
    logger = logging.getLogger("phoenix-ip-radar")
    logger.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s UTC %(levelname)s %(message)s", "%Y-%m-%d %H:%M:%S")
    fmt.converter = time.gmtime
    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    logger.addHandler(sh)
    try:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        fh = logging.FileHandler(LOG_PATH)
        fh.setFormatter(fmt)
        logger.addHandler(fh)
    except OSError:
        pass
    return logger


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def ip_key(ip: str):
    return int(ipaddress.IPv4Address(ip))


def load_allowlist():
    nets = []
    if ALLOWLIST_PATH.exists():
        for raw in ALLOWLIST_PATH.read_text(encoding="utf-8").splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            try:
                if "/" in line:
                    nets.append(ipaddress.ip_network(line, strict=False))
                else:
                    a = ipaddress.ip_address(line)
                    nets.append(ipaddress.ip_network(f"{a}/{a.max_prefixlen}", strict=False))
            except ValueError:
                pass
    return nets


def allowed_public_ip(ip: str, allow_nets) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    if not addr.is_global:
        return False
    if any(addr in n for n in allow_nets):
        return False
    return True


def extract_ips(text: str, allow_nets, stats: dict) -> set[str]:
    out = set()
    for match in IPV4_RE.findall(str(text or "")):
        stats["candidates"] += 1
        if allowed_public_ip(match, allow_nets):
            out.add(match)
        else:
            stats["filtered"] += 1
    return out


def fetch_bytes(url: str, logger: logging.Logger, retries: int = 3) -> bytes:
    last_err = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
            with urllib.request.urlopen(req, timeout=45) as resp:
                return resp.read()
        except Exception as exc:  # noqa: BLE001
            last_err = exc
            logger.warning("fetch attempt %d/%d failed for %s: %s: %s", attempt, retries, url, type(exc).__name__, exc)
            if attempt < retries:
                time.sleep(2 * attempt)
    raise RuntimeError(f"{type(last_err).__name__}: {last_err}")


def parse_feed(spec: dict, raw: bytes, allow_nets, stats: dict) -> set[str]:
    fmt = spec.get("format", "plain_ip_lines")
    text = raw.decode("utf-8-sig", errors="replace")
    ips: set[str] = set()
    if fmt in ("plain_ip_lines", "ip_port_lines"):
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            stats["items"] += 1
            ips.update(extract_ips(line, allow_nets, stats))
    elif fmt == "dominion_indicators_csv":
        reader = csv.DictReader(io.StringIO(text))
        for row in reader:
            stats["items"] += 1
            typ = (row.get("type") or "").strip().lower()
            if typ in ("ip", "ip:port", "host:port"):
                ips.update(extract_ips(row.get("value", ""), allow_nets, stats))
    elif fmt == "csv_column_ip":
        col = spec.get("column", "IP_Address")
        reader = csv.DictReader(io.StringIO(text))
        for row in reader:
            stats["items"] += 1
            ips.update(extract_ips(row.get(col, ""), allow_nets, stats))
    else:
        raise ValueError(f"unknown feed format: {fmt}")
    return ips


def previous_source_ips(source_id: str) -> set[str]:
    f = BY_SOURCE / f"{source_id}.txt"
    if not f.exists():
        return set()
    return {l.strip() for l in f.read_text(encoding="utf-8").splitlines() if l.strip()}


def source_stats_row(src: dict, status: str, count: int, raw_items: int, files: list, error: str | None, fallback: bool) -> dict:
    return {
        "id": src["id"],
        "name": src["name"],
        "repo": src["repo"],
        "description": src["description"],
        "status": status,
        "fallback_used": fallback,
        "unique_ips": count,
        "raw_items": raw_items,
        "files": files,
        "error": error,
    }


def process_source(src: dict, allow_nets, logger: logging.Logger):
    stats = {"items": 0, "candidates": 0, "filtered": 0}
    files_info = []
    errors = []
    ips: set[str] = set()
    for spec in src["feed_urls"]:
        url = spec["url"]
        try:
            raw = fetch_bytes(url, logger)
            file_ips = parse_feed(spec, raw, allow_nets, stats)
            ips |= file_ips
            files_info.append({
                "url": url,
                "format": spec.get("format"),
                "bytes": len(raw),
                "sha256": sha256_bytes(raw),
                "extracted_urls": len(file_ips),
                "status": "ok",
            })
            logger.info("source %s file ok: %s (%d raw items, %d IPs)", src["id"], url, stats["items"], len(file_ips))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{url}: {type(exc).__name__}: {exc}")
            files_info.append({"url": url, "format": spec.get("format"), "status": "error", "error": f"{type(exc).__name__}: {exc}"})
            logger.error("source %s failed: %s (%s)", src["id"], url, exc)
    fallback_used = False
    status = "ok" if not errors else ("partial" if ips else "error")
    if not ips:
        prev = previous_source_ips(src["id"])
        if prev:
            ips = prev
            fallback_used = True
            status = "error-fallback"
            logger.warning("source %s using previous repository list fallback (%d IPs)", src["id"], len(ips))
    return ips, source_stats_row(src, status, len(ips), stats["items"], files_info, "; ".join(errors) or None, fallback_used)


def make_overlap_csv(source_sets: dict[str, set[str]], ids: list[str]) -> str:
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(["source_id"] + ids)
    for a in ids:
        w.writerow([a] + [len(source_sets[a] & source_sets[b]) for b in ids])
    return out.getvalue()


def render_readme(template: str, ctx: dict) -> str:
    text = template
    for k, v in ctx.items():
        text = text.replace("{{" + k + "}}", str(v))
    return text


def update_changelog(added: list, removed: list, total: int, source_rows: list, now: datetime) -> str:
    path = ROOT / "CHANGELOG.md"
    header = "# Changelog\n\nAll notable automated updates from Phoenix IP Radar. Newest first. Times are UTC.\n\n---\n"
    existing = path.read_text(encoding="utf-8") if path.exists() else header
    if not existing.strip():
        existing = header
    entry = (
        f"\n## {now.strftime('%Y-%m-%d %H:%M UTC')} — +{len(added)} / −{len(removed)}\n\n"
        f"- Total unique malicious IPv4: **{total}**\n"
        f"- Added: **{len(added)}** · Removed: **{len(removed)}**\n"
        f"- Source counts: " + ", ".join(f"`{r['id']}`={r['unique_ips']}" for r in source_rows) + "\n"
        f"- Feeds: `data/malicious_ipv4.txt`, `data/malicious_ipv4_cidr.txt`, `data/malicious_ipv4.csv`, `data/statistics.json`\n"
    )
    if "---\n" in existing:
        head, tail = existing.split("---\n", 1)
        existing = head + "---\n" + entry + tail
    else:
        existing = existing + entry
    return existing


def git(args: list[str], logger: logging.Logger, check: bool = True) -> subprocess.CompletedProcess:
    p = subprocess.run(["git", "-C", str(ROOT)] + args, capture_output=True, text=True)
    if p.stdout.strip():
        logger.info("git %s: %s", " ".join(args), p.stdout.strip().splitlines()[-1])
    if p.stderr.strip():
        logger.warning("git %s stderr: %s", " ".join(args), p.stderr.strip()[:500])
    if check and p.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {p.returncode}: {p.stderr[:500]}")
    return p


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--push", action="store_true", help="commit and push updated data to GitHub")
    args = ap.parse_args()
    logger = setup_logging()
    DATA.mkdir(parents=True, exist_ok=True)
    BY_SOURCE.mkdir(parents=True, exist_ok=True)
    cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    allow_nets = load_allowlist()
    now = now_utc()
    logger.info("starting Phoenix IP Radar update — sources=%d allowlist_entries=%d", len(cfg["sources"]), len(allow_nets))

    source_sets: dict[str, set[str]] = {}
    source_rows = []
    source_ids = [s["id"] for s in cfg["sources"]]
    for src in cfg["sources"]:
        ips, row = process_source(src, allow_nets, logger)
        source_sets[src["id"]] = ips
        source_rows.append(row)

    all_ips = set().union(*source_sets.values()) if source_sets else set()
    if not all_ips:
        logger.error("aborting: no valid IPs collected from any source; repository left unchanged")
        return 2

    prev_path = DATA / "malicious_ipv4.txt"
    previous_ips = set(prev_path.read_text(encoding="utf-8").splitlines()) if prev_path.exists() else set()
    added = sorted(all_ips - previous_ips, key=ip_key)
    removed = sorted(previous_ips - all_ips, key=ip_key)
    sorted_ips = sorted(all_ips, key=ip_key)

    # Per-source lists and changes
    prev_source_sets = {sid: previous_source_ips(sid) for sid in source_ids}
    for sid in source_ids:
        write_text(BY_SOURCE / f"{sid}.txt", "".join(f"{ip}\n" for ip in sorted(source_sets[sid], key=ip_key)))
        row = next(r for r in source_rows if r["id"] == sid)
        row["added"] = len(source_sets[sid] - prev_source_sets[sid])
        row["removed"] = len(prev_source_sets[sid] - source_sets[sid])
        row["previous_unique_ips"] = len(prev_source_sets[sid])

    # Main blocklists
    files = {}
    ipv4_txt = "".join(f"{ip}\n" for ip in sorted_ips)
    write_text(DATA / "malicious_ipv4.txt", ipv4_txt)
    cidr_txt = "".join(f"{ip}/32\n" for ip in sorted_ips)
    write_text(DATA / "malicious_ipv4_cidr.txt", cidr_txt)
    csv_path = DATA / "malicious_ipv4.csv"
    csv_buf = io.StringIO()
    w = csv.writer(csv_buf, lineterminator="\n")
    w.writerow(["ip", "source_count", "sources"])
    for ip in sorted_ips:
        srcs = sorted(sid for sid in source_ids if ip in source_sets[sid])
        w.writerow([ip, len(srcs), ";".join(srcs)])
    write_text(csv_path, csv_buf.getvalue())
    write_text(DATA / "new_ips.txt", "".join(f"{ip}\n" for ip in added))
    write_text(DATA / "removed_ips.txt", "".join(f"{ip}\n" for ip in removed))
    write_text(DATA / "source_overlap.csv", make_overlap_csv(source_sets, source_ids))

    for rel, content in [
        ("data/malicious_ipv4.txt", ipv4_txt),
        ("data/malicious_ipv4_cidr.txt", cidr_txt),
        ("data/malicious_ipv4.csv", csv_buf.getvalue()),
        ("data/new_ips.txt", "".join(f"{ip}\n" for ip in added)),
        ("data/removed_ips.txt", "".join(f"{ip}\n" for ip in removed)),
        ("data/source_overlap.csv", make_overlap_csv(source_sets, source_ids)),
    ]:
        b = content.encode("utf-8")
        files[rel] = {"lines": content.count("\n"), "bytes": len(b), "sha256": sha256_bytes(b)}

    statistics = {
        "project": cfg["project"],
        "repo": f"https://github.com/kamrulx86/{cfg['repo']}",
        "generated_at_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_unique_ipv4": len(sorted_ips),
        "previous_total_unique_ipv4": len(previous_ips),
        "added_count": len(added),
        "removed_count": len(removed),
        "allowlist_entries": len(allow_nets),
        "sources": source_rows,
        "source_overlap": {a: {b: len(source_sets[a] & source_sets[b]) for b in source_ids} for a in source_ids},
        "files": files,
        "files_list": ["data/new_ips.txt", "data/removed_ips.txt"],
        "schedule": "Twice daily at 03:00 UTC and 15:00 UTC with a random delay up to 2 hours (VPS systemd timer).",
        "data_policy": "Only globally routable IPv4 addresses. Private, loopback, reserved, documentation and allowlisted addresses are excluded. Upstream sources retain their own licenses and terms.",
    }
    write_text(DATA / "statistics.json", json.dumps(statistics, indent=2) + "\n")
    write_text(DATA / "changes.json", json.dumps({
        "generated_at_utc": statistics["generated_at_utc"],
        "added_count": len(added),
        "removed_count": len(removed),
        "current_total": len(sorted_ips),
        "previous_total": len(previous_ips),
        "added_file": "data/new_ips.txt",
        "removed_file": "data/removed_ips.txt",
        "by_source": {r["id"]: {"added": r["added"], "removed": r["removed"], "total": r["unique_ips"]} for r in source_rows},
    }, indent=2) + "\n")

    # README tables
    source_table = "\n".join(
        f"| `{r['id']}` | [{r['name']}]({r['repo']}) | {r['status']} | {r['unique_ips']} | +{r['added']} / −{r['removed']} |"
        for r in source_rows
    )
    overlap_head = "| source | " + " | ".join(f"`{sid}`" for sid in source_ids) + " |"
    overlap_sep = "|---|" + "|".join("---:" for _ in source_ids) + "|"
    overlap_body = "\n".join(
        "| `" + a + "` | " + " | ".join(str(len(source_sets[a] & source_sets[b])) for b in source_ids) + " |"
        for a in source_ids
    )
    files_table = "\n".join(
        f"| `{rel}` | {meta['lines']} | {meta['bytes']:,} | `{meta['sha256'][:16]}…` |"
        for rel, meta in files.items()
    )
    ctx = {
        "GENERATED_AT": now.strftime("%Y-%m-%d %H:%M UTC"),
        "TOTAL": len(sorted_ips),
        "ADDED": len(added),
        "REMOVED": len(removed),
        "PREVIOUS_TOTAL": len(previous_ips),
        "SOURCE_COUNT": len(source_rows),
        "SOURCES_OK": sum(1 for r in source_rows if r["status"] == "ok"),
        "SOURCE_ROWS": source_table,
        "OVERLAP_HEAD": overlap_head,
        "OVERLAP_SEP": overlap_sep,
        "OVERLAP_ROWS": overlap_body,
        "FILE_ROWS": files_table,
    }
    template = TEMPLATE_PATH.read_text(encoding="utf-8")
    write_text(ROOT / "README.md", render_readme(template, ctx))
    write_text(ROOT / "CHANGELOG.md", update_changelog(added, removed, len(sorted_ips), source_rows, now))

    logger.info("finished: total=%d added=%d removed=%d previous=%d", len(sorted_ips), len(added), len(removed), len(previous_ips))
    if args.push:
        try:
            git(["add", "-A"], logger)
            status = git(["status", "--porcelain"], logger)
            if not status.stdout.strip():
                logger.info("no changes to commit")
                return 0
            msg = f"chore(data): refresh IOC snapshot {now.strftime('%Y-%m-%d %H:%M UTC')} (+{len(added)} / -{len(removed)})"
            git(["commit", "-m", msg], logger)
            git(["push", "origin", "HEAD:main"], logger)
            logger.info("pushed to GitHub: %s", statistics["repo"])
        except Exception as exc:  # noqa: BLE001
            logger.error("git publish failed: %s", exc)
            return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

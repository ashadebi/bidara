#!/usr/bin/env python3
"""Cegatan DNS stats for Bidara, backend-only (no dashboard).

net-snmp extend script: prints catalog key=value counters that
Bidara's Cegatan DNS template polls over SNMP (one OID). Reads
dnsdist's local web API and `unbound-control stats_noreset`
locally on the DNS host — the same sources the Cegatan dashboard
collectors use. Host CPU/RAM/disk/interface stay on normal SNMP.

Install on the DNS host:
  install -m 0755 cegatan-stats.py /usr/local/bin/cegatan-stats.py
  echo 'extend cegatan /usr/local/bin/cegatan-stats.py' >> /etc/snmp/snmpd.conf
  systemctl restart snmpd

The snmpd user needs read access to the dnsdist api key file
(/etc/dnsdist/api.key, if present) and to the unbound-control
socket/keys. Env overrides: CEGATAN_DNSDIST_URL, CEGATAN_DNSDIST_KEY,
CEGATAN_UNBOUND_CONTROL, CEGATAN_CDB_COUNT_FILE.
"""
import json
import os
import shutil
import subprocess
import urllib.request

DNSDIST_URL = os.environ.get(
    "CEGATAN_DNSDIST_URL",
    "http://127.0.0.1:8083/api/v1/servers/localhost/statistics")
DNSDIST_KEY = os.environ.get("CEGATAN_DNSDIST_KEY", "/etc/dnsdist/api.key")
UNBOUND_CONTROL = os.environ.get("CEGATAN_UNBOUND_CONTROL", "unbound-control")


def dnsdist_stats():
    req = urllib.request.Request(DNSDIST_URL)
    try:
        with open(DNSDIST_KEY, encoding="utf-8") as fh:
            key = fh.read().strip()
        if key:
            req.add_header("X-Api-Key", key)
    except OSError:
        pass
    with urllib.request.urlopen(req, timeout=3) as resp:
        data = json.loads(resp.read().decode("utf-8", "replace"))
    if isinstance(data, list):
        return {i["name"]: i["value"] for i in data
                if isinstance(i, dict) and "name" in i
                and isinstance(i.get("value"), (int, float))}
    return data if isinstance(data, dict) else {}


def unbound_stats():
    p = subprocess.run([UNBOUND_CONTROL, "stats_noreset"],
                       capture_output=True, text=True, timeout=5)
    if p.returncode != 0:
        raise RuntimeError("unbound-control failed")
    kv = {}
    for line in p.stdout.splitlines():
        if "=" in line:
            k, _, v = line.partition("=")
            kv[k.strip()] = v.strip()
    return kv


def num(d, *keys):
    for k in keys:
        if isinstance(d.get(k), (int, float)):
            return float(d[k])
    return 0.0


def main():
    out = {}
    try:
        d = dnsdist_stats()
        queries = num(d, "queries", "total-queries")
        drops = (num(d, "rule-drop", "blocked", "drops")
                 + num(d, "acl-drops") + num(d, "dyn-blocked"))
        out["queries"] = queries
        out["drops"] = drops
        out["allowed"] = max(queries - drops, 0)
        out["responses"] = (num(d, "frontend-noerror")
                            + num(d, "frontend-nxdomain")
                            + num(d, "frontend-servfail"))
        out["nxdomain"] = num(d, "frontend-nxdomain")
        out["servfail"] = num(d, "frontend-servfail")
        latency_us = num(d, "latency-avg100", "latency_avg100")
        if latency_us:
            out["latency_avg_ms"] = latency_us / 1000.0
        out["dnsdist_up"] = 1
    except Exception:
        out["dnsdist_up"] = 0
    try:
        kv = unbound_stats()
        def f(key):
            try:
                return float(kv.get(key, 0) or 0)
            except ValueError:
                return 0.0
        hits = f("total.num.cachehits")
        misses = f("total.num.cachemiss")
        out["cache_hits"] = hits
        out["cache_misses"] = misses
        if hits + misses > 0:
            out["cache_hit_pct"] = round(100.0 * hits / (hits + misses), 2)
        out["recursed"] = f("total.num.recursereplies")
        if "servfail" not in out:
            out["servfail"] = f("total.num.servfail")
        out["unbound_up"] = 1
    except Exception:
        out["unbound_up"] = 0
    try:
        with open("/proc/loadavg", encoding="utf-8") as fh:
            out["load1"] = float(fh.read().split()[0])
        mem = {}
        with open("/proc/meminfo", encoding="utf-8") as fh:
            for line in fh:
                k, _, v = line.partition(":")
                mem[k.strip()] = int(v.split()[0])
        total = mem.get("MemTotal", 0)
        avail = mem.get("MemAvailable", mem.get("MemFree", 0))
        if total:
            out["mem_used_pct"] = round(100.0 * (total - avail) / total, 1)
        usage = shutil.disk_usage("/")
        out["disk_used_pct"] = round(100.0 * usage.used / usage.total, 1)
    except (OSError, ValueError, IndexError):
        pass
    cdb_count_file = os.environ.get("CEGATAN_CDB_COUNT_FILE", "")
    if cdb_count_file:
        try:
            with open(cdb_count_file, encoding="utf-8") as fh:
                out["cdb_entries"] = int(fh.read().strip())
        except (OSError, ValueError):
            pass
    for key in sorted(out):
        value = out[key]
        print(f"{key}={value:g}" if isinstance(value, float)
              else f"{key}={value}")


if __name__ == "__main__":
    main()

# Cegatan DNS — backend-only monitoring via SNMP extend

For a Cegatan install **without the dashboard** (dnsdist + Unbound
only): there is no `/metrics` endpoint, because that is served by
the dashboard. dnsdist and Unbound have no SNMP agent of their own,
and host SNMP (net-snmp) alone gives CPU/RAM/disk/network but no
DNS QPS.

So Bidara polls one extra OID from the same net-snmp agent: an
`extend` script on the DNS host reads dnsdist's local web API
(`127.0.0.1:8083`) and `unbound-control stats_noreset` locally and
prints `key=value` counters (queries, allowed, drops, responses,
cache hits/misses, recursed, SERVFAIL, NXDOMAIN, latency, up
flags, load/RAM/disk). Bidara turns the counters into QPS graphs —
the same Cegatan DNS template items as the dashboard `/metrics`
source. No extra port, no SSH credentials stored in Bidara.

## Install on the DNS host

```sh
apt install snmpd            # if net-snmp is not installed yet
install -m 0755 cegatan-stats.py /usr/local/bin/cegatan-stats.py
echo 'extend cegatan /usr/local/bin/cegatan-stats.py' >> /etc/snmp/snmpd.conf
systemctl restart snmpd
/usr/local/bin/cegatan-stats.py   # sanity: key=value lines, queries=...
```

The snmpd user needs read access to:

- `/etc/dnsdist/api.key` (only if dnsdist web API uses an API key;
  override path with `CEGATAN_DNSDIST_KEY`)
- the unbound-control socket/keys (`unbound-control stats_noreset`
  must work as the snmpd user; override binary with
  `CEGATAN_UNBOUND_CONTROL`)

Restrict SNMP to your management network / Bidara host as usual
(community or SNMPv3, firewall). The extend output contains only
aggregate counters — no domain names, no client IPs.

## In Bidara

Add/Edit Device → template **Cegatan DNS** → SNMP version/community
as for any host → **Metrics Source: Backend only — SNMP extend**
→ **Test Cegatan Metrics** (shows live QPS) → Save → Create Graphs
(QPS graph first, default-checked). Extend OID can stay empty
(default token `cegatan` =
`.1.3.6.1.4.1.8072.1.3.2.3.1.2.7.99.101.103.97.116.97.110`).

Not available from this source (same honesty rule as `/metrics`):
CDB-blocked QPS/% (dnstap-only), per-qtype, per-downstream,
REFUSED/timeouts, latency p95. BIRD/BGP/RTBH/sync-age are
dashboard-only today.

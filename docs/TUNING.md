# Bidara tuning guide

Recommendations for PostgreSQL/TimescaleDB, the Monitor queries, and the
poller, by host size and device count. The shipped `docker-compose.yml`
defaults target a 4 GiB VM; override per host with the `BIDARA_PG_*`
variables in `.env` instead of editing the compose file.

## PostgreSQL / TimescaleDB

`metric_samples` is a TimescaleDB hypertable with 1-day chunks. A host
migrated with years of RRD history can have 700+ chunks, which makes
*unbounded* latest-sample lookups (`ORDER BY ts DESC LIMIT 1` with no time
bound) probe every chunk index per series. Bidara bounds those lookups to
7 days and materializes the Monitor CTEs; keep that pattern in any custom
query: always add a `ts > now() - interval '...'` bound so chunk
exclusion applies, and rely on the `(series_id, ts)` primary key.

Suggested settings (already the compose defaults for 4 GiB):

| Setting | 2 GiB / <100 devices | 4 GiB / 100–500 devices | 8 GiB+ / 500+ devices |
|---|---|---|---|
| `shared_buffers` | 384MB | 768MB | 2GB |
| `effective_cache_size` | 1GB | 2GB | 6GB |
| `work_mem` | 8MB | 16MB | 32MB |
| `maintenance_work_mem` | 128MB | 256MB | 512MB |
| `max_connections` | 50 | 50 | 100 |
| `max_parallel_workers` | 2 | 4 | 8 |
| `max_parallel_workers_per_gather` | 1 | 2 | 4 |

Fixed in compose for all sizes: `random_page_cost=1.1` (SSD),
`effective_io_concurrency=200`, `checkpoint_timeout=15min`,
`checkpoint_completion_target=0.9`, `max_wal_size=2GB`,
`min_wal_size=512MB`, `wal_compression=on`, and aggressive autovacuum for
hypertable chunks (`autovacuum_naptime=30s`,
`autovacuum_vacuum_scale_factor=0.05`,
`autovacuum_analyze_scale_factor=0.02`,
`autovacuum_vacuum_cost_limit=1000`).

Do not size `shared_buffers` above ~25% of RAM on a VM whose balloon
minimum is half its RAM, and remember `work_mem` is per sort/hash node,
not per connection. The server and poller pools are small
(poller `max_connections=8`), so `max_connections=50` is plenty.

For very long imported history, consider a larger chunk interval for new
installs (e.g. 7 days) before importing, or compression/retention on old
chunks; do not change the interval on a live hypertable without a plan.

## Monitor / latest-sample queries

- Latest per series: `CROSS JOIN LATERAL (... WHERE series_id=$1
  AND ts > now() - interval '7 days' ORDER BY ts DESC LIMIT 1)`.
- Aggregate CTEs feeding a join should be `AS MATERIALIZED` when the
  planner underestimates the driving CTE (it estimated 1 row for a
  530-row Advanced Ping series set, re-executing the lateral lookup
  530×530 times).
- Auto-refresh pages must not stack requests: guard the fetch with an
  in-flight flag and skip ticks while the previous request runs.

## Poller concurrency

- `BIDARA_POLL_CONCURRENCY` (default 256; 64 is a good start on a
  4 GiB / shared host), `BIDARA_POLL_PER_DEVICE` (default 4),
  `BIDARA_SNMP_TIMEOUT_MS` (default 500), `BIDARA_SNMP_RETRIES`
  (default 3). Raise concurrency only if a cycle approaches the
  60-second interval; watch `poller_runs` duration and failure counts.
- Dead devices cost the most: timeout × retries per item. Clean up
  stale OIDs/hosts instead of raising timeouts.

## Verify

```sql
-- Active tuning
SELECT name, setting, unit FROM pg_settings WHERE name IN
 ('shared_buffers','effective_cache_size','work_mem',
  'maintenance_work_mem','random_page_cost','max_connections',
  'max_parallel_workers','checkpoint_timeout','max_wal_size',
  'autovacuum_vacuum_scale_factor');

-- Who is running what, and for how long
SELECT pid, state, now() - query_start AS running_for,
       left(query, 100) AS query
FROM pg_stat_activity
WHERE datname = current_database() AND state = 'active'
  AND pid <> pg_backend_pid();

-- Chunk count (history length indicator)
SELECT count(*) FROM timescaledb_information.chunks
WHERE hypertable_name = 'metric_samples';
```

A healthy Monitor query on a few hundred devices returns in tens of
milliseconds. If several identical Monitor queries stack up for tens of
seconds, check for an unbounded latest-sample lookup and a missing
auto-refresh guard before adding RAM.

//! Bidara poller binary (tahap 3: polling nyata).
//!
//! Env: DATABASE_URL (wajib), BIDARA_POLL_INTERVAL_SECS,
//! BIDARA_POLL_CONCURRENCY, BIDARA_POLL_PER_DEVICE,
//! BIDARA_SNMP_TIMEOUT_MS, BIDARA_SNMP_RETRIES,
//! BIDARA_POLL_DEVICE_LIMIT (ramp subset), BIDARA_POLL_ONCE=1.

use bidara_poller::{run_engine, EngineConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let url = std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL is not set")?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(8)
        .connect(&url)
        .await?;
    let config = EngineConfig::from_env();
    eprintln!(
        "bidara-poller: interval={}s concurrency={} per_device={} timeout={}ms retries={} device_limit={} once={}",
        config.interval_secs,
        config.concurrency,
        config.per_device,
        config.snmp_timeout_ms,
        config.snmp_retries,
        config.device_limit,
        config.once
    );
    tokio::select! {
        result = run_engine(pool, config) => result,
        _ = tokio::signal::ctrl_c() => {
            eprintln!("bidara-poller: stopping");
            Ok(())
        }
    }
}

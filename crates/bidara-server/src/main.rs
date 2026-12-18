//! Bidara server binary. Bind address from `BIDARA_LISTEN`
//! (default `127.0.0.1:8180`); timezone Asia/Jakarta per SOP.
//! Bila `DATABASE_URL` diset: konek Postgres, jalankan migrasi,
//! dashboard menampilkan metadata hasil impor.

use std::net::SocketAddr;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let listen = std::env::var("BIDARA_LISTEN").unwrap_or_else(|_| "127.0.0.1:8180".to_owned());
    let addr: SocketAddr = listen.parse()?;
    let mut state = bidara_server::AppState::default();
    if let Ok(url) = std::env::var("DATABASE_URL") {
        let pool = sqlx::postgres::PgPool::connect(&url).await?;
        let applied = bidara_db::migrate(&pool).await?;
        eprintln!("bidara-server: database connected, new migrations: {applied:?}");
        bidara_server::spawn_background(pool.clone());
        state.db = Some(pool);
    } else {
        eprintln!("bidara-server: DATABASE_URL not set, skeleton mode without DB");
    }
    let listener = tokio::net::TcpListener::bind(addr).await?;
    eprintln!("bidara-server: http://{addr} (Asia/Jakarta)");
    axum::serve(listener, bidara_server::router_with_state(state)).await?;
    Ok(())
}

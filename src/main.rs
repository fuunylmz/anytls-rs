mod padding;
mod protocol;
mod session;
mod socks;
mod server;
mod client;

use crate::padding::PaddingFactory;
use crate::server::Server;
use crate::client::Client;
use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand};
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{info, Level};
use tracing_subscriber::FmtSubscriber;

#[derive(Parser)]
#[command(name = "anytls-rs")]
#[command(about = "Rust implementation of anytls protocol")]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    #[arg(long, global = true, default_value = "info")]
    log_level: String,
}

#[derive(Subcommand)]
enum Commands {
    Server {
        #[arg(short, long, default_value = "0.0.0.0:8443")]
        listen: String,

        #[arg(short, long)]
        password: String,

        #[arg(long)]
        cert: String,

        #[arg(long)]
        key: String,
    },
    Client {
        #[arg(short, long, default_value = "127.0.0.1:1080")]
        listen: String,

        #[arg(short, long)]
        server: String,

        #[arg(short, long)]
        password: String,

        #[arg(long)]
        sni: Option<String>,

        #[arg(long)]
        insecure: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    let level = match cli.log_level.to_lowercase().as_str() {
        "debug" => Level::DEBUG,
        "warn" => Level::WARN,
        "error" => Level::ERROR,
        _ => Level::INFO,
    };

    let subscriber = FmtSubscriber::builder()
        .with_max_level(level)
        .finish();
    tracing::subscriber::set_global_default(subscriber).expect("setting default subscriber failed");

    // Initialize default padding scheme
    let pf = PaddingFactory::new(crate::padding::DEFAULT_PADDING_SCHEME.as_bytes())
        .ok_or_else(|| anyhow!("Failed to load default padding scheme"))?;
    let padding_factory = Arc::new(RwLock::new(pf));

    match cli.command {
        Commands::Server { listen, password, cert, key } => {
            let server = Server::new(listen, &password, &cert, &key, padding_factory)?;
            server.run().await?;
        }
        Commands::Client { listen, server, password, sni, insecure } => {
            let sni = sni.unwrap_or_else(|| {
                // Extract host from server address
                server.split(':').next().unwrap_or("").to_string()
            });
            let client = Client::new(listen, server, sni, &password, insecure, padding_factory)?;
            client.run().await?;
        }
    }

    Ok(())
}

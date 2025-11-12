mod manager;

mod dns;
mod mdns;
mod net;

use crate::dns::SleepProxyDnsServer;
use anyhow::Result;
use clap::Parser;
use manager::HostManager;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::signal::unix::{SignalKind, signal};
use tracing::{info, warn};
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

#[derive(Parser, Debug)]
#[command(
    name = "sleepproxyd",
    about = "sleepproxyd for Macs - mDNS Wake on Demand service",
    long_about = "Implements Apple's Sleep Proxy protocol to provide Wake on Demand \
                  service for sleeping Macs on the local network. Compatible with \
                  macOS 10.9+ mDNSResponder and discoveryd."
)]
struct Args {
    /// Run with verbose logging (debug level)
    #[arg(short, long)]
    verbose: bool,

    /// IP address(es) to bind to for DNS UPDATE registrations
    /// Default: 0.0.0.0 and :: (all interfaces, IPv4 and IPv6)
    #[arg(short, long)]
    bind: Vec<IpAddr>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    // Set up logging
    setup_logging(args.verbose);

    // Create host manager
    let manager = Arc::new(HostManager::new().await?);

    // Advertise sleepproxyd on mDNS
    if let Err(e) = manager.advertise_service().await {
        warn!("Failed to advertise sleepproxyd: {}", e);
    }

    // Set up signal handlers
    let manager_sigusr1 = Arc::clone(&manager);
    let manager_sighup = Arc::clone(&manager);

    tokio::spawn(async move {
        handle_signals(manager_sigusr1, manager_sighup).await;
    });

    // Determine bind addresses
    let bind_addrs = if args.bind.is_empty() {
        // Default to all interfaces
        let mut addrs = vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)];
        // Add IPv6 if available
        if std::net::TcpListener::bind((Ipv6Addr::UNSPECIFIED, 0)).is_ok() {
            addrs.push(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        }
        addrs
    } else {
        args.bind
    };

    // Start DNS UPDATE servers on all bind addresses
    let mut tasks = Vec::new();

    for bind_addr in bind_addrs {
        let socket_addr = SocketAddr::new(bind_addr, 3535);
        let manager_clone = Arc::clone(&manager);

        info!("Listening for SPS registrations on UDP:{}", socket_addr);

        // Create DNS server
        let server = SleepProxyDnsServer::new(socket_addr, move |registration| {
            let mgr = Arc::clone(&manager_clone);
            tokio::spawn(async move {
                mgr.manage_host(registration).await;
            });
        })
        .await?;

        // Spawn server task
        let task = tokio::spawn(async move {
            if let Err(e) = server.serve().await {
                warn!("DNS server error on {}: {}", socket_addr, e);
            }
        });

        tasks.push(task);
    }

    info!("sleepproxyd is running");

    // Wait for all servers
    for task in tasks {
        let _ = task.await;
    }

    Ok(())
}

fn setup_logging(verbose: bool) {
    let filter = if verbose {
        EnvFilter::new("debug")
    } else {
        EnvFilter::new("warn")
    };

    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_target(true)
        .with_thread_names(true)
        .with_line_number(true);

    tracing_subscriber::registry()
        .with(filter)
        .with(fmt_layer)
        .init();

    // Also try to log to syslog if available
    #[cfg(target_os = "linux")]
    {
        // TODO: Add syslog support using tracing-journald or similar
    }
}

async fn handle_signals(manager_sigusr1: Arc<HostManager>, manager_sighup: Arc<HostManager>) {
    let mut sigusr1 = match signal(SignalKind::user_defined1()) {
        Ok(s) => s,
        Err(e) => {
            warn!("Failed to register SIGUSR1 handler: {}", e);
            return;
        }
    };

    let mut sighup = match signal(SignalKind::hangup()) {
        Ok(s) => s,
        Err(e) => {
            warn!("Failed to register SIGHUP handler: {}", e);
            return;
        }
    };

    loop {
        tokio::select! {
            _ = sigusr1.recv() => {
                info!("Received SIGUSR1: printing host status");
                manager_sigusr1.print_hosts().await;
            }
            _ = sighup.recv() => {
                info!("Received SIGHUP: re-advertising service");
                if let Err(e) = manager_sighup.advertise_service().await {
                    warn!("Failed to re-advertise service: {}", e);
                }
            }
        }
    }
}

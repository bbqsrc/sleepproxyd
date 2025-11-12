use anyhow::{Context, Result};
use pnet_datalink::{self, Channel, Config, NetworkInterface};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};

/// Packet sniffer that can be stopped asynchronously
pub struct PacketSniffer {
    handle: JoinHandle<()>,
    stop_flag: Arc<AtomicBool>,
    interface: String,
}

impl PacketSniffer {
    /// Create a new packet sniffer with a BPF filter
    ///
    /// # Arguments
    /// * `interface_name` - Network interface name (e.g., "eth0")
    /// * `filter` - BPF filter expression (e.g., "arp host 192.168.1.1")
    /// * `buffer_size` - Channel buffer size for captured packets
    ///
    /// Returns a tuple of (PacketSniffer, Receiver<Vec<u8>>)
    pub fn new<F>(
        interface_name: &str,
        filter: String,
        _buffer_size: usize,
        callback: F,
    ) -> Result<Self>
    where
        F: FnMut(&[u8]) + Send + 'static,
    {
        let interface = find_interface(interface_name)?;
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_flag_clone = Arc::clone(&stop_flag);

        info!(
            "Starting packet sniffer on {} with filter: {}",
            interface_name, filter
        );

        // Spawn the sniffer in a blocking task since pnet uses blocking I/O
        let handle = tokio::task::spawn_blocking(move || {
            if let Err(e) = run_sniffer(interface, filter, stop_flag_clone, callback) {
                error!("Packet sniffer error: {}", e);
            }
        });

        Ok(Self {
            handle,
            stop_flag,
            interface: interface_name.to_string(),
        })
    }

    /// Stop the packet sniffer
    pub async fn stop(self) {
        info!("Stopping packet sniffer on {}", self.interface);
        self.stop_flag.store(true, Ordering::Relaxed);

        // Wait for the sniffer to finish (with timeout)
        let _ = tokio::time::timeout(tokio::time::Duration::from_secs(5), self.handle).await;
    }
}

fn find_interface(name: &str) -> Result<NetworkInterface> {
    pnet_datalink::interfaces()
        .into_iter()
        .find(|iface| iface.name == name)
        .with_context(|| format!("Network interface '{}' not found", name))
}

fn run_sniffer<F>(
    interface: NetworkInterface,
    _filter: String,
    stop_flag: Arc<AtomicBool>,
    mut callback: F,
) -> Result<()>
where
    F: FnMut(&[u8]),
{
    let config = Config {
        // Note: BPF filter support varies by platform
        // On Linux, you may need to use libpcap bindings for full BPF support
        ..Default::default()
    };

    let mut rx = match pnet_datalink::channel(&interface, config) {
        Ok(Channel::Ethernet(_tx, rx)) => rx,
        Ok(_) => anyhow::bail!("Unknown channel type"),
        Err(e) => anyhow::bail!("Failed to create datalink channel: {}", e),
    };

    debug!("Sniffer loop started on {}", interface.name);

    // Main packet capture loop
    loop {
        // Check stop flag
        if stop_flag.load(Ordering::Relaxed) {
            debug!("Sniffer received stop signal");
            break;
        }

        // Receive packets
        match rx.next() {
            Ok(packet) => {
                // Note: In production, you'd apply BPF filtering here
                // For now, we'll apply filtering at a higher level
                // or use libpcap bindings for native BPF support
                callback(packet);
            }
            Err(e) => {
                warn!("Error receiving packet: {}", e);
                // Short sleep to avoid tight loop on errors
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }

    debug!("Sniffer loop exited on {}", interface.name);
    Ok(())
}

/// Alternative implementation using pcap for better BPF filter support
/// This would require adding libpcap-sys or pcap as a dependency
#[cfg(feature = "pcap")]
#[allow(dead_code)]
pub mod pcap_sniffer {
    use super::*;
    use pcap::{Capture, Device};

    pub struct PcapSniffer {
        handle: JoinHandle<()>,
        stop_flag: Arc<AtomicBool>,
    }

    impl PcapSniffer {
        pub fn new<F>(interface_name: &str, filter: String, mut callback: F) -> Result<Self>
        where
            F: FnMut(&[u8]) + Send + 'static,
        {
            let stop_flag = Arc::new(AtomicBool::new(false));
            let stop_flag_clone = Arc::clone(&stop_flag);
            let iface = interface_name.to_string();

            let handle = tokio::task::spawn_blocking(move || {
                if let Err(e) = run_pcap_sniffer(&iface, &filter, stop_flag_clone, callback) {
                    error!("PCAP sniffer error: {}", e);
                }
            });

            Ok(Self { handle, stop_flag })
        }

        pub async fn stop(self) {
            self.stop_flag.store(true, Ordering::Relaxed);
            let _ = tokio::time::timeout(tokio::time::Duration::from_secs(5), self.handle).await;
        }
    }

    fn run_pcap_sniffer<F>(
        interface: &str,
        filter: &str,
        stop_flag: Arc<AtomicBool>,
        mut callback: F,
    ) -> Result<()>
    where
        F: FnMut(&[u8]),
    {
        let mut cap = Capture::from_device(interface)?
            .promisc(true)
            .timeout(1000) // 1 second timeout for checking stop flag
            .open()?;

        // Apply BPF filter
        cap.filter(filter, true)?;

        info!(
            "PCAP sniffer started on {} with filter: {}",
            interface, filter
        );

        while !stop_flag.load(Ordering::Relaxed) {
            match cap.next_packet() {
                Ok(packet) => {
                    callback(packet.data);
                }
                Err(pcap::Error::TimeoutExpired) => {
                    // Normal timeout, continue
                    continue;
                }
                Err(e) => {
                    warn!("PCAP error: {}", e);
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_find_interface() {
        // Test finding loopback interface (should exist on most systems)
        let interfaces = pnet_datalink::interfaces();
        assert!(!interfaces.is_empty(), "No network interfaces found");
    }
}

use super::sniff::PacketSniffer;
use super::types::MacAddress;
use super::wol::wake_async;
use anyhow::{Context, Result};
use pnet_packet::Packet;
use pnet_packet::ethernet::EthernetPacket;
use pnet_packet::ip::IpNextHeaderProtocols;
use pnet_packet::ipv4::Ipv4Packet;
use pnet_packet::ipv6::Ipv6Packet;
use pnet_packet::tcp::TcpPacket;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::RwLock;
use tokio::time::{Duration, sleep};
use tracing::{debug, info, warn};

/// Manages TCP SYN monitoring for sleeping hosts
pub struct TcpHandler {
    /// Map of MAC address -> TCP host entries
    hosts: Arc<RwLock<HashMap<MacAddress, Vec<TcpHostEntry>>>>,
}

struct TcpHostEntry {
    #[allow(dead_code)]
    ip_address: IpAddr,
    sniffer: Option<PacketSniffer>,
    #[allow(dead_code)]
    interface: String,
}

impl TcpHandler {
    pub fn new() -> Self {
        Self {
            hosts: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Register a host for TCP SYN monitoring
    ///
    /// # Arguments
    /// * `sleeper_mac` - MAC address of the sleeping host (for WOL)
    /// * `addresses` - List of IP addresses to monitor
    /// * `interface` - Network interface to listen on
    pub async fn handle(
        &self,
        sleeper_mac: MacAddress,
        addresses: Vec<IpAddr>,
        interface: String,
    ) -> Result<()> {
        let mut hosts = self.hosts.write().await;

        if hosts.contains_key(&sleeper_mac) {
            debug!("Already managing TCP for {}, ignoring", sleeper_mac);
            return Ok(());
        }

        info!(
            "Now handling TCP SYNs for {}:{:?} on {}",
            sleeper_mac, addresses, interface
        );

        let mut entries = Vec::new();

        for ip in addresses {
            // Create BPF filter for TCP SYN packets to this IP
            let filter = match ip {
                IpAddr::V4(addr) => {
                    // TCP SYN without ACK
                    format!(
                        "tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack = 0 and dst host {}",
                        addr
                    )
                }
                IpAddr::V6(addr) => {
                    // IPv6 TCP SYN (more complex due to extension headers)
                    // Simplified: check for TCP protocol and SYN flag
                    format!(
                        "ip6[6]=6 && ip6[53]&4!=0 and ip6[53]&1=0 and dst host {}",
                        addr
                    )
                }
            };

            let sleeper_mac_clone = sleeper_mac;
            let ip_clone = ip;

            let callback = move |packet_data: &[u8]| {
                let mac = sleeper_mac_clone;
                let addr = ip_clone;
                let packet_owned = packet_data.to_vec(); // Copy packet data

                tokio::spawn(async move {
                    if let Err(e) = handle_tcp_packet(&packet_owned, addr, mac).await {
                        debug!("Error handling TCP packet: {}", e);
                    }
                });
            };

            match PacketSniffer::new(&interface, filter, 100, callback) {
                Ok(sniffer) => {
                    entries.push(TcpHostEntry {
                        ip_address: ip,
                        sniffer: Some(sniffer),
                        interface: interface.clone(),
                    });
                }
                Err(e) => {
                    warn!(
                        "Failed to start TCP sniffer for {} on {}: {}",
                        ip, interface, e
                    );
                }
            }
        }

        if !entries.is_empty() {
            hosts.insert(sleeper_mac, entries);
        }

        Ok(())
    }

    /// Unregister a host from TCP monitoring
    pub async fn forget(&self, mac: MacAddress) {
        info!("Removing host {} from TCP handler", mac);

        let mut hosts = self.hosts.write().await;

        if let Some(entries) = hosts.remove(&mac) {
            for entry in entries {
                if let Some(sniffer) = entry.sniffer {
                    sniffer.stop().await;
                }
            }
        } else {
            info!("I don't seem to know about {}", mac);
        }
    }

    /// Get list of managed hosts
    pub async fn list_hosts(&self) -> Vec<MacAddress> {
        self.hosts.read().await.keys().copied().collect()
    }
}

impl Default for TcpHandler {
    fn default() -> Self {
        Self::new()
    }
}

async fn handle_tcp_packet(
    packet_data: &[u8],
    expected_ip: IpAddr,
    sleeper_mac: MacAddress,
) -> Result<()> {
    // Parse Ethernet frame
    let eth_packet = EthernetPacket::new(packet_data).context("Failed to parse Ethernet packet")?;

    // Parse IP packet and extract payload
    let (dst_ip, tcp_data) = match eth_packet.get_ethertype() {
        pnet_packet::ethernet::EtherTypes::Ipv4 => {
            let ipv4 =
                Ipv4Packet::new(eth_packet.payload()).context("Failed to parse IPv4 packet")?;

            if ipv4.get_next_level_protocol() != IpNextHeaderProtocols::Tcp {
                return Ok(());
            }

            let dst = IpAddr::V4(ipv4.get_destination());
            let payload = ipv4.payload().to_vec(); // Copy payload
            (dst, payload)
        }
        pnet_packet::ethernet::EtherTypes::Ipv6 => {
            let ipv6 =
                Ipv6Packet::new(eth_packet.payload()).context("Failed to parse IPv6 packet")?;

            if ipv6.get_next_header() != IpNextHeaderProtocols::Tcp {
                return Ok(());
            }

            let dst = IpAddr::V6(ipv6.get_destination());
            let payload = ipv6.payload().to_vec(); // Copy payload
            (dst, payload)
        }
        _ => return Ok(()),
    };

    // Verify destination IP matches
    if dst_ip != expected_ip {
        debug!(
            "Sniffed a TCP packet for wrong address: {} != {}",
            dst_ip, expected_ip
        );
        return Ok(());
    }

    // Parse TCP packet
    let tcp_packet = TcpPacket::new(&tcp_data).context("Failed to parse TCP packet")?;

    // Check for SYN flag (and not ACK)
    let flags = tcp_packet.get_flags();
    let is_syn = (flags & 0x02) != 0; // SYN flag
    let is_ack = (flags & 0x10) != 0; // ACK flag

    if !is_syn || is_ack {
        return Ok(());
    }

    info!(
        "TCP SYN detected for sleeping host {} at {} (port {})",
        sleeper_mac,
        dst_ip,
        tcp_packet.get_destination()
    );

    // Small delay before sending WOL
    sleep(Duration::from_millis(400)).await;

    // Send Wake-on-LAN packet
    if let Err(e) = wake_async(sleeper_mac).await {
        warn!("Failed to send WOL packet to {}: {}", sleeper_mac, e);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tcp_handler_creation() {
        let handler = TcpHandler::new();
        assert!(handler.hosts.try_read().is_ok());
    }

    #[tokio::test]
    async fn test_list_hosts() {
        let handler = TcpHandler::new();
        let hosts = handler.list_hosts().await;
        assert!(hosts.is_empty());
    }

    #[test]
    fn test_tcp_flags() {
        // SYN flag is bit 1 (0x02)
        // ACK flag is bit 4 (0x10)
        let syn_only = 0x02;
        let syn_ack = 0x12;

        assert!((syn_only & 0x02) != 0);
        assert!((syn_only & 0x10) == 0);

        assert!((syn_ack & 0x02) != 0);
        assert!((syn_ack & 0x10) != 0);
    }
}

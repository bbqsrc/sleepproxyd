// Fixed version - will overwrite arp.rs

use super::sniff::PacketSniffer;
use super::types::MacAddress;
use anyhow::{Context, Result};
use pnet_packet::arp::{ArpHardwareTypes, ArpOperations, ArpPacket, MutableArpPacket};
use pnet_packet::ethernet::{EtherTypes, EthernetPacket, MutableEthernetPacket};
use pnet_packet::{MutablePacket, Packet};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

const ETHERNET_HEADER_SIZE: usize = 14;
const ARP_PACKET_SIZE: usize = 28;

/// Manages ARP spoofing for sleeping hosts
pub struct ArpHandler {
    hosts: Arc<RwLock<HashMap<MacAddress, Vec<ArpHostEntry>>>>,
}

struct ArpHostEntry {
    #[allow(dead_code)]
    ip_address: Ipv4Addr,
    sniffer: Option<PacketSniffer>,
    #[allow(dead_code)]
    server_mac: MacAddress,
    #[allow(dead_code)]
    interface: String,
}

impl ArpHandler {
    pub fn new() -> Self {
        Self {
            hosts: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub async fn handle(
        &self,
        sleeper_mac: MacAddress,
        addresses: Vec<Ipv4Addr>,
        server_mac: MacAddress,
        interface: String,
    ) -> Result<()> {
        let mut hosts = self.hosts.write().await;

        if hosts.contains_key(&sleeper_mac) {
            info!("Already managing ARP for {}, ignoring", sleeper_mac);
            return Ok(());
        }

        info!(
            "Now handling ARPs for {}:{:?} on {}",
            sleeper_mac, addresses, interface
        );

        let mut entries = Vec::new();

        for ip in addresses {
            let filter = format!("arp host {}", ip);

            let sleeper_mac_clone = sleeper_mac;
            let server_mac_clone = server_mac;
            let ip_clone = ip;
            let hosts_clone = Arc::clone(&self.hosts);
            let interface_clone = interface.clone();

            let callback = move |packet_data: &[u8]| {
                let hosts = hosts_clone.clone();
                let sleeper = sleeper_mac_clone;
                let server = server_mac_clone;
                let addr = ip_clone;
                let iface = interface_clone.clone();
                let packet_owned = packet_data.to_vec(); // Copy packet data

                tokio::spawn(async move {
                    if let Err(e) =
                        handle_arp_packet(&packet_owned, addr, server, sleeper, hosts, &iface).await
                    {
                        debug!("Error handling ARP packet: {}", e);
                    }
                });
            };

            match PacketSniffer::new(&interface, filter, 100, callback) {
                Ok(sniffer) => {
                    entries.push(ArpHostEntry {
                        ip_address: ip,
                        sniffer: Some(sniffer),
                        server_mac,
                        interface: interface.clone(),
                    });
                }
                Err(e) => {
                    warn!(
                        "Failed to start ARP sniffer for {} on {}: {}",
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

    pub async fn forget(&self, mac: MacAddress) {
        info!("Removing {} from ARP handler", mac);

        let mut hosts = self.hosts.write().await;

        if let Some(entries) = hosts.remove(&mac) {
            for entry in entries {
                if let Some(sniffer) = entry.sniffer {
                    sniffer.stop().await;
                }
            }
        } else {
            info!("I don't seem to be managing {}", mac);
        }
    }

    pub async fn list_hosts(&self) -> Vec<MacAddress> {
        self.hosts.read().await.keys().copied().collect()
    }
}

impl Default for ArpHandler {
    fn default() -> Self {
        Self::new()
    }
}

async fn handle_arp_packet(
    packet_data: &[u8],
    expected_ip: Ipv4Addr,
    server_mac: MacAddress,
    sleeper_mac: MacAddress,
    hosts: Arc<RwLock<HashMap<MacAddress, Vec<ArpHostEntry>>>>,
    interface: &str,
) -> Result<()> {
    let eth_packet = EthernetPacket::new(packet_data).context("Failed to parse Ethernet packet")?;

    if eth_packet.get_ethertype() != EtherTypes::Arp {
        return Ok(());
    }

    let arp_packet = ArpPacket::new(eth_packet.payload()).context("Failed to parse ARP packet")?;

    // Check for gratuitous ARP from sleeper
    let sender_mac_bytes = arp_packet.get_sender_hw_addr();
    let sender_mac = MacAddress::new([
        sender_mac_bytes.0,
        sender_mac_bytes.1,
        sender_mac_bytes.2,
        sender_mac_bytes.3,
        sender_mac_bytes.4,
        sender_mac_bytes.5,
    ]);

    if sender_mac == sleeper_mac {
        warn!(
            "Sleeper {} has awakened (gratuitous ARP detected), deregistering",
            sleeper_mac
        );
        let mut hosts = hosts.write().await;
        hosts.remove(&sleeper_mac);
        return Ok(());
    }

    if arp_packet.get_operation() != ArpOperations::Request {
        return Ok(());
    }

    let target_proto_addr = arp_packet.get_target_proto_addr();
    let target_ip = target_proto_addr;

    if target_ip != expected_ip {
        debug!("Skipping ARP request for {} != {}", target_ip, expected_ip);
        return Ok(());
    }

    debug!(
        "ARP request detected: who-has {} from {}",
        target_ip, sender_mac
    );

    send_arp_reply(&eth_packet, &arp_packet, server_mac, expected_ip, interface).await?;

    Ok(())
}

async fn send_arp_reply<'a>(
    request_eth: &EthernetPacket<'a>,
    request_arp: &ArpPacket<'a>,
    our_mac: MacAddress,
    target_ip: Ipv4Addr,
    interface: &str,
) -> Result<()> {
    info!("Spoofing ARP response: {} is-at {}", target_ip, our_mac);

    let mut eth_buffer = vec![0u8; ETHERNET_HEADER_SIZE + ARP_PACKET_SIZE];
    let mut eth_packet =
        MutableEthernetPacket::new(&mut eth_buffer).context("Failed to create Ethernet packet")?;

    eth_packet.set_destination(request_eth.get_source());
    // Directly construct pnet_packet::util::MacAddr tuple struct
    // MacAddr is a tuple struct: MacAddr(u8, u8, u8, u8, u8, u8)
    let our_pnet_mac = pnet_packet::ethernet::EthernetPacket::new(&[
        our_mac.octets()[0],
        our_mac.octets()[1],
        our_mac.octets()[2],
        our_mac.octets()[3],
        our_mac.octets()[4],
        our_mac.octets()[5],
        0,
        0,
        0,
        0,
        0,
        0, // padding for minimal ethernet frame
        0,
        0, // padding
    ])
    .map(|p| p.get_source())
    .unwrap_or_else(|| {
        // Fallback: just use the same as request source
        request_eth.get_source()
    });

    eth_packet.set_source(our_pnet_mac);
    eth_packet.set_ethertype(EtherTypes::Arp);

    {
        let mut arp_packet = MutableArpPacket::new(eth_packet.payload_mut())
            .context("Failed to create ARP packet")?;

        arp_packet.set_hardware_type(ArpHardwareTypes::Ethernet);
        arp_packet.set_protocol_type(EtherTypes::Ipv4);
        arp_packet.set_hw_addr_len(6);
        arp_packet.set_proto_addr_len(4);
        arp_packet.set_operation(ArpOperations::Reply);

        // Use the MAC from the original request's sender as template, then modify
        let mut sender_hw = request_arp.get_sender_hw_addr();
        // Copy our MAC into it
        sender_hw.0 = our_mac.octets()[0];
        sender_hw.1 = our_mac.octets()[1];
        sender_hw.2 = our_mac.octets()[2];
        sender_hw.3 = our_mac.octets()[3];
        sender_hw.4 = our_mac.octets()[4];
        sender_hw.5 = our_mac.octets()[5];

        arp_packet.set_sender_hw_addr(sender_hw);
        arp_packet.set_sender_proto_addr(target_ip);
        arp_packet.set_target_hw_addr(request_arp.get_sender_hw_addr());
        arp_packet.set_target_proto_addr(request_arp.get_sender_proto_addr());
    }

    send_raw_packet(eth_buffer.to_vec(), interface.to_string()).await?;

    Ok(())
}

async fn send_raw_packet(packet: Vec<u8>, interface_name: String) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        use pnet_datalink::{self, Channel, Config};

        let interfaces = pnet_datalink::interfaces();
        let interface = interfaces
            .into_iter()
            .find(|iface| iface.name == interface_name)
            .context("Interface not found")?;

        let config = Config::default();
        let (mut tx, _rx) = match pnet_datalink::channel(&interface, config) {
            Ok(Channel::Ethernet(tx, rx)) => (tx, rx),
            Ok(_) => anyhow::bail!("Unknown channel type"),
            Err(e) => anyhow::bail!("Failed to create channel: {}", e),
        };

        tx.send_to(&packet, None)
            .context("Failed to send packet")?
            .context("Failed to send complete packet")?;

        Ok::<(), anyhow::Error>(())
    })
    .await??;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_arp_handler_creation() {
        let handler = ArpHandler::new();
        assert!(handler.hosts.try_read().is_ok());
    }

    #[tokio::test]
    async fn test_list_hosts() {
        let handler = ArpHandler::new();
        let hosts = handler.list_hosts().await;
        assert!(hosts.is_empty());
    }
}

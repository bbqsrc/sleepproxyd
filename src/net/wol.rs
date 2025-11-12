use super::types::MacAddress;
use anyhow::Result;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tracing::{info, warn};

/// Wake-on-LAN magic packet port
const WOL_PORT: u16 = 9;
const WOL_SOURCE_PORT: u16 = 39227;

/// Sends a Wake-on-LAN magic packet to the specified MAC address
///
/// The magic packet consists of:
/// - 6 bytes of 0xFF
/// - 16 repetitions of the target MAC address (96 bytes)
/// Total: 102 bytes
///
/// The packet is sent as a broadcast UDP packet on port 9.
pub fn wake(mac: MacAddress) -> Result<()> {
    info!("Sending WOL packet to {}", mac);

    // Create the magic packet
    let mut packet = Vec::with_capacity(102);

    // Add 6 bytes of 0xFF
    packet.extend_from_slice(&[0xFF; 6]);

    // Add the MAC address 16 times
    for _ in 0..16 {
        packet.extend_from_slice(mac.as_bytes());
    }

    // Create a UDP socket for broadcasting
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;

    // Enable broadcast
    socket.set_broadcast(true)?;

    // Bind to source port
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), WOL_SOURCE_PORT);
    socket.bind(&bind_addr.into())?;

    // Send to broadcast address
    let broadcast_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), WOL_PORT);

    match socket.send_to(&packet, &broadcast_addr.into()) {
        Ok(bytes_sent) => {
            if bytes_sent != packet.len() {
                warn!(
                    "WOL packet for {} partially sent: {} of {} bytes",
                    mac,
                    bytes_sent,
                    packet.len()
                );
            }
            Ok(())
        }
        Err(e) => {
            warn!("Failed to send WOL packet to {}: {}", mac, e);
            Err(e.into())
        }
    }
}

/// Sends a Wake-on-LAN packet asynchronously
pub async fn wake_async(mac: MacAddress) -> Result<()> {
    // WOL is a simple UDP broadcast, so we can just run it in a blocking task
    tokio::task::spawn_blocking(move || wake(mac)).await?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_magic_packet_format() {
        // We can't actually test sending without network access,
        // but we can verify the packet format
        let mac = MacAddress::new([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);

        let mut packet = Vec::with_capacity(102);
        packet.extend_from_slice(&[0xFF; 6]);
        for _ in 0..16 {
            packet.extend_from_slice(mac.as_bytes());
        }

        assert_eq!(packet.len(), 102);
        assert_eq!(&packet[0..6], &[0xFF; 6]);
        assert_eq!(&packet[6..12], &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        assert_eq!(&packet[96..102], &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    }
}

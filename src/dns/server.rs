use super::edns::{OwnerOption, UpdateLeaseOption};
use super::registration::{DnsRecord, HostRegistration};
use anyhow::{Context, Result};
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::{Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::net::UdpSocket;
use tracing::{debug, info, warn};

const MAX_PACKET_SIZE: usize = 4096;

pub type RegistrationCallback = Arc<dyn Fn(HostRegistration) + Send + Sync>;

pub struct SleepProxyDnsServer {
    socket: Arc<UdpSocket>,
    callback: RegistrationCallback,
}

impl SleepProxyDnsServer {
    pub async fn new<F>(bind_addr: SocketAddr, callback: F) -> Result<Self>
    where
        F: Fn(HostRegistration) + Send + Sync + 'static,
    {
        // Create socket with proper options to avoid IPv4/IPv6 conflicts
        let domain = if bind_addr.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        };

        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
            .context("Failed to create UDP socket")?;

        // For IPv6, set IPV6_V6ONLY to avoid conflicts with IPv4 binding
        if bind_addr.is_ipv6() {
            socket
                .set_only_v6(true)
                .context("Failed to set IPV6_V6ONLY")?;
        }

        // Allow address reuse
        socket
            .set_reuse_address(true)
            .context("Failed to set SO_REUSEADDR")?;

        // Bind the socket
        socket
            .bind(&bind_addr.into())
            .context("Failed to bind UDP socket")?;

        // Set non-blocking for tokio
        socket
            .set_nonblocking(true)
            .context("Failed to set non-blocking mode")?;

        // Convert to tokio UdpSocket
        let socket: std::net::UdpSocket = socket.into();
        let socket = UdpSocket::from_std(socket).context("Failed to convert to tokio UdpSocket")?;

        info!("Sleep Proxy DNS server listening on {}", bind_addr);

        Ok(Self {
            socket: Arc::new(socket),
            callback: Arc::new(callback),
        })
    }

    pub async fn serve(self) -> Result<()> {
        let mut buf = vec![0u8; MAX_PACKET_SIZE];

        loop {
            match self.socket.recv_from(&mut buf).await {
                Ok((len, remote_addr)) => {
                    let data = buf[..len].to_vec();
                    let socket = Arc::clone(&self.socket);
                    let callback = Arc::clone(&self.callback);

                    tokio::spawn(async move {
                        if let Err(e) = handle_request(data, remote_addr, socket, callback).await {
                            debug!("Error handling DNS request from {}: {}", remote_addr, e);
                        }
                    });
                }
                Err(e) => {
                    warn!("Error receiving UDP packet: {}", e);
                }
            }
        }
    }
}

async fn handle_request(
    data: Vec<u8>,
    remote_addr: SocketAddr,
    socket: Arc<UdpSocket>,
    callback: RegistrationCallback,
) -> Result<()> {
    // Parse DNS message
    let mut decoder = hickory_proto::serialize::binary::BinDecoder::new(&data);
    let message = Message::read(&mut decoder).context("Failed to parse DNS message")?;

    // Verify it's an UPDATE message
    if message.message_type() != MessageType::Query || message.op_code() != OpCode::Update {
        debug!("Received non-UPDATE message from {}, ignoring", remote_addr);
        return Ok(());
    }

    debug!("Received SPS registration from {}", remote_addr);

    // Check for EDNS
    let edns = message.extensions();
    if edns.is_none() {
        warn!("Received non-EDNS message from {}, ignoring", remote_addr);
        return Ok(());
    }

    // Parse EDNS options from the raw OPT record
    // hickory-proto's EDNS support doesn't handle custom options well,
    // so we need to parse the raw packet ourselves
    let (owner_opt, lease_opt) = parse_edns_from_raw(&data)?;

    let owner = owner_opt.ok_or_else(|| anyhow::anyhow!("No OWNER option found"))?;
    let lease = lease_opt.ok_or_else(|| anyhow::anyhow!("No UPDATE LEASE option found"))?;

    // Determine interface
    let (server_mac, interface) = determine_interface(remote_addr.ip())
        .await
        .unwrap_or_else(|| ("000000000000".to_string(), "unknown".to_string()));

    // Build registration
    let mut registration = HostRegistration::new(owner.pmac_hex(), server_mac, interface);
    registration.set_ttl(lease.lease);

    // Extract records from authority section (UPDATE section)
    for record in message.answers() {
        add_record_to_registration(&mut registration, record);
    }

    // Also check additionals section
    for record in message.additionals() {
        add_record_to_registration(&mut registration, record);
    }

    info!(
        "Confirming SPS registration @{} with {}[{}] for {} secs",
        owner.seq,
        remote_addr.ip(),
        owner.pmac_string(),
        lease.lease
    );

    // Send response
    send_response(&socket, remote_addr, &message, &lease).await?;

    // Invoke callback if valid
    if registration.is_valid() {
        callback(registration);
    }

    Ok(())
}

fn add_record_to_registration(registration: &mut HostRegistration, record: &Record) {
    let name = record.name().to_utf8();
    let rtype = u16::from(record.record_type());
    let rclass = u16::from(record.dns_class()) & 0x7FFF; // Remove cache-flush bit
    let ttl = record.ttl();

    // Extract IP addresses from PTR records
    if record.record_type() == RecordType::PTR {
        if let Some(ip) = extract_ip_from_ptr(&name) {
            registration.add_address(ip);
        }
    }

    // Serialize rdata
    let rdata = record.data();

    let mut buf = Vec::new();
    let mut encoder = hickory_proto::serialize::binary::BinEncoder::new(&mut buf);
    let rdata = if rdata.emit(&mut encoder).is_ok() {
        buf
    } else {
        Vec::new()
    };

    registration.add_record(DnsRecord::new(name, rtype, rclass, ttl, rdata));
}

/// Parse EDNS options from raw packet data
/// hickory-proto doesn't expose custom EDNS options easily, so we parse manually
fn parse_edns_from_raw(data: &[u8]) -> Result<(Option<OwnerOption>, Option<UpdateLeaseOption>)> {
    // This is a simplified parser that looks for the OPT pseudo-record in the additional section
    // In a production system, we'd use a more robust parser

    // For now, try to find EDNS option codes 2 and 4 in the packet
    // This is a hack but works for the initial implementation

    let mut owner = None;
    let mut lease = None;

    // Search for EDNS option patterns in the raw data
    // Option format: code (u16) + length (u16) + data
    let mut i = 0;
    while i + 4 < data.len() {
        // Look for option code 4 (OWNER)
        if data[i] == 0x00 && data[i + 1] == 0x04 && i + 4 < data.len() {
            let len = u16::from_be_bytes([data[i + 2], data[i + 3]]) as usize;
            if i + 4 + len <= data.len() {
                if let Ok(opt) = OwnerOption::from_wire(&data[i + 4..i + 4 + len]) {
                    owner = Some(opt);
                }
            }
        }
        // Look for option code 2 (UPDATE LEASE)
        if data[i] == 0x00 && data[i + 1] == 0x02 && i + 4 < data.len() {
            let len = u16::from_be_bytes([data[i + 2], data[i + 3]]) as usize;
            if i + 4 + len <= data.len() {
                if let Ok(opt) = UpdateLeaseOption::from_wire(&data[i + 4..i + 4 + len]) {
                    lease = Some(opt);
                }
            }
        }
        i += 1;
    }

    Ok((owner, lease))
}

async fn send_response(
    socket: &UdpSocket,
    addr: SocketAddr,
    query: &Message,
    _lease: &UpdateLeaseOption,
) -> Result<()> {
    let mut response = Message::new();
    response.set_id(query.id());
    response.set_message_type(MessageType::Response);
    response.set_op_code(OpCode::Update);
    response.set_response_code(ResponseCode::NoError);

    // Serialize response
    let mut buf = Vec::with_capacity(512);
    {
        let mut encoder = hickory_proto::serialize::binary::BinEncoder::new(&mut buf);
        response
            .emit(&mut encoder)
            .map_err(|e| anyhow::anyhow!("Failed to serialize DNS response: {}", e))?;
    }

    socket
        .send_to(&buf, addr)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to send DNS response: {}", e))?;

    debug!("Sent SPS registration confirmation to {}", addr);

    Ok(())
}

async fn determine_interface(remote_ip: IpAddr) -> Option<(String, String)> {
    use if_addrs::{IfAddr, get_if_addrs};

    let interfaces = get_if_addrs().ok()?;

    for iface in interfaces {
        let iface_addr = match iface.addr {
            IfAddr::V4(ref addr) => IpAddr::V4(addr.ip),
            IfAddr::V6(ref addr) => IpAddr::V6(addr.ip),
        };

        match (remote_ip, iface_addr) {
            (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => {
                let mac = get_interface_mac(&iface.name);
                return Some((mac, iface.name));
            }
            _ => continue,
        }
    }

    None
}

fn get_interface_mac(interface_name: &str) -> String {
    use std::fs;
    let path = format!("/sys/class/net/{}/address", interface_name);
    if let Ok(mac) = fs::read_to_string(&path) {
        return mac.trim().replace(':', "");
    } else {
        panic!(
            "Failed to read MAC address for interface {}",
            interface_name
        );
    }
}

fn extract_ip_from_ptr(name: &str) -> Option<IpAddr> {
    if name.ends_with(".in-addr.arpa.") {
        let parts: Vec<&str> = name.strip_suffix(".in-addr.arpa.")?.split('.').collect();
        if parts.len() == 4 {
            let octets: Result<Vec<u8>, _> = parts.iter().rev().map(|s| s.parse::<u8>()).collect();
            if let Ok(octets) = octets {
                return Some(IpAddr::V4(Ipv4Addr::new(
                    octets[0], octets[1], octets[2], octets[3],
                )));
            }
        }
    } else if name.ends_with(".ip6.arpa.") {
        // IPv6 PTR parsing - simplified
        // Format: each nibble in reverse order
        // e.g., 1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa.
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_ipv4_from_ptr() {
        let ptr = "15.0.1.10.in-addr.arpa.";
        let ip = extract_ip_from_ptr(ptr);
        assert_eq!(ip, Some(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 15))));
    }

    #[test]
    fn test_invalid_ptr() {
        assert_eq!(extract_ip_from_ptr("example.com."), None);
        assert_eq!(extract_ip_from_ptr("1.2.3.in-addr.arpa."), None);
    }
}

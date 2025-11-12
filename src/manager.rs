use crate::dns::HostRegistration;
use crate::mdns::MdnsHandler;
use crate::mdns::handler::DnsRecordInfo;
use crate::net::{MacAddress, arp::ArpHandler, tcp::TcpHandler};
use anyhow::Result;
use hickory_proto::rr::{DNSClass, RecordType};
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use tokio::time::{Duration, sleep};
use tracing::{info, warn};

/// Manages the lifecycle of sleeping hosts
pub struct HostManager {
    arp_handler: Arc<ArpHandler>,
    tcp_handler: Arc<TcpHandler>,
    mdns_handler: Arc<MdnsHandler>,
}

impl HostManager {
    /// Create a new host manager
    pub async fn new() -> Result<Self> {
        Ok(Self {
            arp_handler: Arc::new(ArpHandler::new()),
            tcp_handler: Arc::new(TcpHandler::new()),
            mdns_handler: Arc::new(MdnsHandler::new().await?),
        })
    }

    /// Handle a new host registration
    ///
    /// This implements the registration workflow:
    /// 1. Wait 5 seconds to prevent immediate waking
    /// 2. Start ARP handler
    /// 3. Start TCP handler
    /// 4. Advertise via mDNS
    pub async fn manage_host(&self, info: HostRegistration) {
        info!(
            "Registering sleep proxy client: {} with {} addresses",
            info.mac_address,
            info.addresses.len()
        );

        // Wait 5 seconds to prevent immediate waking by backlogged requests
        sleep(Duration::from_secs(5)).await;

        // Parse MAC address
        let mac = match MacAddress::from_str(&info.mac_address) {
            Ok(m) => m,
            Err(e) => {
                warn!("Invalid MAC address {}: {}", info.mac_address, e);
                return;
            }
        };

        let server_mac = match MacAddress::from_str(&info.server_mac) {
            Ok(m) => m,
            Err(e) => {
                warn!("Invalid server MAC address {}: {}", info.server_mac, e);
                return;
            }
        };

        // Separate IPv4 and IPv6 addresses
        let ipv4_addrs: Vec<std::net::Ipv4Addr> = info
            .addresses
            .iter()
            .filter_map(|addr| match addr {
                IpAddr::V4(a) => Some(*a),
                _ => None,
            })
            .collect();

        // Start ARP handler (IPv4 only)
        if !ipv4_addrs.is_empty() {
            if let Err(e) = self
                .arp_handler
                .handle(mac, ipv4_addrs, server_mac, info.interface.clone())
                .await
            {
                warn!("Failed to start ARP handler for {}: {}", mac, e);
            }
        }

        // Start TCP handler (both IPv4 and IPv6)
        if let Err(e) = self
            .tcp_handler
            .handle(mac, info.addresses.clone(), info.interface.clone())
            .await
        {
            warn!("Failed to start TCP handler for {}: {}", mac, e);
        }

        // Convert DNS records for mDNS advertisement
        let mdns_records: Vec<DnsRecordInfo> = info
            .records
            .iter()
            .map(|record| {
                // Parse record type and class
                let rtype = RecordType::from(record.rtype);
                let rclass = DNSClass::from(record.rclass & 0x7FFF); // Remove cache-flush bit

                DnsRecordInfo::new(
                    record.name.clone(),
                    rtype,
                    rclass,
                    record.ttl,
                    record.rdata.clone(),
                )
            })
            .collect();

        // Advertise via mDNS last
        if let Err(e) = self
            .mdns_handler
            .handle(info.mac_address.clone(), mdns_records)
            .await
        {
            warn!("Failed to start mDNS handler for {}: {}", mac, e);
        }

        info!("Successfully registered sleep proxy client: {}", mac);
    }

    /// Deregister a host
    ///
    /// This implements the deregistration workflow:
    /// 1. Drop mDNS advertisement first (prevent name collision)
    /// 2. Stop TCP handler
    /// 3. Stop ARP handler
    #[allow(dead_code)]
    pub async fn forget_host(&self, mac_str: &str) {
        warn!("De-registering {} from SPS", mac_str);

        // Stop mDNS first
        self.mdns_handler.forget(mac_str).await;

        // Parse MAC address
        let mac = match MacAddress::from_str(mac_str) {
            Ok(m) => m,
            Err(_) => return,
        };

        // Stop TCP handler
        self.tcp_handler.forget(mac).await;

        // Stop ARP handler
        self.arp_handler.forget(mac).await;
    }

    /// Print status of all managed hosts (for debugging)
    pub async fn print_hosts(&self) {
        let mdns_hosts = self.mdns_handler.list_hosts().await;
        let arp_hosts = self.arp_handler.list_hosts().await;
        let tcp_hosts = self.tcp_handler.list_hosts().await;

        info!("MDNS hosts: {:?}", mdns_hosts);
        info!("ARP hosts: {:?}", arp_hosts);
        info!("TCP hosts: {:?}", tcp_hosts);
    }

    /// Advertise the sleepproxyd
    pub async fn advertise_service(&self) -> Result<()> {
        self.mdns_handler.advertise_service().await?;
        Ok(())
    }

    /// Get reference to mDNS handler (for TCP handler coordination)
    #[allow(dead_code)]
    pub fn mdns_handler(&self) -> Arc<MdnsHandler> {
        Arc::clone(&self.mdns_handler)
    }
}

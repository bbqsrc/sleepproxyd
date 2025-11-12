use std::net::IpAddr;

/// Information about a host registering with the sleepproxyd
#[derive(Debug, Clone)]
pub struct HostRegistration {
    /// MAC address of the sleeping client (hex string without delimiters)
    pub mac_address: String,

    /// List of IP addresses the host wants to be proxied
    pub addresses: Vec<IpAddr>,

    /// DNS records to be advertised via mDNS
    pub records: Vec<DnsRecord>,

    /// TTL / lease time in seconds
    pub ttl: u32,

    /// MAC address of the sleepproxyd's interface
    pub server_mac: String,

    /// Network interface the registration came in on
    pub interface: String,
}

/// Simplified DNS record representation
#[derive(Debug, Clone)]
pub struct DnsRecord {
    pub name: String,
    pub rtype: u16,
    pub rclass: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

impl DnsRecord {
    pub fn new(name: String, rtype: u16, rclass: u16, ttl: u32, rdata: Vec<u8>) -> Self {
        Self {
            name,
            rtype,
            rclass,
            ttl,
            rdata,
        }
    }
}

impl HostRegistration {
    pub fn new(mac_address: String, server_mac: String, interface: String) -> Self {
        Self {
            mac_address,
            addresses: Vec::new(),
            records: Vec::new(),
            ttl: 7200, // Default 2 hour lease
            server_mac,
            interface,
        }
    }

    pub fn add_address(&mut self, addr: IpAddr) {
        if !self.addresses.contains(&addr) {
            self.addresses.push(addr);
        }
    }

    pub fn add_record(&mut self, record: DnsRecord) {
        self.records.push(record);
    }

    pub fn set_ttl(&mut self, ttl: u32) {
        self.ttl = ttl;
    }

    /// Check if this is a valid registration (has both owner and lease options)
    pub fn is_valid(&self) -> bool {
        !self.mac_address.is_empty() && !self.addresses.is_empty()
    }
}

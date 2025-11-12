use super::avahi::{AvahiClient, AvahiEntryGroup, ServiceRecord};
use anyhow::Result;
use hickory_proto::rr::{DNSClass, RecordType};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

/// DNS record types we support
const SUPPORTED_TYPES: &[RecordType] = &[
    RecordType::PTR,
    RecordType::A,
    RecordType::AAAA,
    RecordType::TXT,
    RecordType::SRV,
];

/// Manages mDNS advertisements via Avahi
pub struct MdnsHandler {
    client: AvahiClient,
    /// Map of MAC address -> EntryGroup
    hosts: Arc<RwLock<HashMap<String, AvahiEntryGroup>>>,
}

impl MdnsHandler {
    /// Create a new mDNS handler
    pub async fn new() -> Result<Self> {
        let client = AvahiClient::new().await?;

        Ok(Self {
            client,
            hosts: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    /// Handle mDNS advertisement for a sleeping host
    ///
    /// # Arguments
    /// * `mac` - MAC address of the sleeping host (used as key)
    /// * `records` - DNS records to advertise
    pub async fn handle(&self, mac: String, records: Vec<DnsRecordInfo>) -> Result<()> {
        let mut hosts = self.hosts.write().await;

        if hosts.contains_key(&mac) {
            debug!("Already handling mDNS for {}", mac);
            return Ok(());
        }

        info!("Now mirroring mDNS advertisements from {} to Avahi", mac);

        // Create a new entry group
        let group = self.client.create_entry_group().await?;

        // Add all records to the group
        for record in records {
            // Skip unsupported record types
            if !SUPPORTED_TYPES.contains(&record.rtype) {
                warn!("Skipping unsupported DNS record type: {:?}", record.rtype);
                continue;
            }

            // Skip non-IN class records
            if record.rclass != DNSClass::IN {
                warn!("Skipping non-IN class record: {:?}", record.rclass);
                continue;
            }

            // Remove cache-flush bit
            let class = u16::from(record.rclass) & 0x7FFF;

            match group
                .add_record(
                    super::IF_UNSPEC,
                    super::PROTO_UNSPEC,
                    256, // Use multicast
                    &record.name,
                    class,
                    record.rtype.into(),
                    record.ttl,
                    &record.rdata,
                )
                .await
            {
                Ok(_) => {
                    info!("Added mDNS record: {} {:?}", record.name, record.rtype);
                }
                Err(e) => {
                    // Check for invalid domain name error
                    if e.to_string().contains("InvalidDomainName") {
                        warn!(
                            "Skipping mDNS record with invalid domain name: {}",
                            record.name
                        );
                        continue;
                    }
                    warn!("Failed to add mDNS record {}: {}", record.name, e);
                }
            }
        }

        // Commit the entry group
        group.commit().await?;

        // Store the group
        hosts.insert(mac, group);

        Ok(())
    }

    /// Stop advertising for a sleeping host
    pub async fn forget(&self, mac: &str) {
        info!("Removing {} from mDNS handler & Avahi", mac);

        let mut hosts = self.hosts.write().await;

        if let Some(group) = hosts.remove(mac) {
            if let Err(e) = group.free().await {
                warn!("Error freeing Avahi EntryGroup for {}: {}", mac, e);
            }
        } else {
            debug!("Not managing mDNS for {}", mac);
        }
    }

    /// Register the sleepproxyd advertisement
    pub async fn advertise_service(&self) -> Result<AvahiEntryGroup> {
        let service = ServiceRecord::new(
            // Format: <SPSType>-<SPSPortability>-<SPSMarginalPower>-<SPSTotalPower>.<SPSFeatureFlags> <label>
            // SPSType should be 10 for compatibility
            "10-34-10-70 SleepProxyServer".to_string(),
            "_sleep-proxy._udp".to_string(),
        )
        .with_port(3535)
        .with_domain(String::new())
        .with_host(String::new()); // Empty host = localhost

        let group = self.client.register_service(&service).await?;

        info!("Advertised sleepproxyd on mDNS");

        Ok(group)
    }

    /// List currently managed hosts
    pub async fn list_hosts(&self) -> Vec<String> {
        self.hosts.read().await.keys().cloned().collect()
    }
}

/// Simplified DNS record info
#[derive(Debug, Clone)]
pub struct DnsRecordInfo {
    pub name: String,
    pub rtype: RecordType,
    pub rclass: DNSClass,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

impl DnsRecordInfo {
    pub fn new(
        name: String,
        rtype: RecordType,
        rclass: DNSClass,
        ttl: u32,
        rdata: Vec<u8>,
    ) -> Self {
        Self {
            name,
            rtype,
            rclass,
            ttl,
            rdata,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_supported_types() {
        assert!(SUPPORTED_TYPES.contains(&RecordType::A));
        assert!(SUPPORTED_TYPES.contains(&RecordType::PTR));
        assert!(!SUPPORTED_TYPES.contains(&RecordType::CNAME));
    }
}

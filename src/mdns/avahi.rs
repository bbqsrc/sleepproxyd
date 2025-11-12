use anyhow::{Context, Result};
use tracing::{debug, info};
use zbus::{Connection, Proxy};

/// Avahi D-Bus interface names
const AVAHI_DBUS_NAME: &str = "org.freedesktop.Avahi";
const AVAHI_DBUS_PATH: &str = "/";
const AVAHI_SERVER_INTERFACE: &str = "org.freedesktop.Avahi.Server";
const AVAHI_ENTRY_GROUP_INTERFACE: &str = "org.freedesktop.Avahi.EntryGroup";

/// Wrapper for Avahi D-Bus communication
pub struct AvahiClient {
    connection: Connection,
}

impl AvahiClient {
    /// Create a new Avahi client connected to the system bus
    pub async fn new() -> Result<Self> {
        let connection = Connection::system()
            .await
            .context("Failed to connect to system D-Bus")?;

        Ok(Self { connection })
    }

    /// Create a new Avahi EntryGroup
    pub async fn create_entry_group(&self) -> Result<AvahiEntryGroup> {
        let server_proxy = Proxy::new(
            &self.connection,
            AVAHI_DBUS_NAME,
            AVAHI_DBUS_PATH,
            AVAHI_SERVER_INTERFACE,
        )
        .await?;

        // Call EntryGroupNew() to create a new group
        let group_path: zbus::zvariant::OwnedObjectPath = server_proxy
            .call("EntryGroupNew", &())
            .await
            .context("Failed to create Avahi EntryGroup")?;

        debug!("Created Avahi EntryGroup: {}", group_path);

        Ok(AvahiEntryGroup {
            connection: self.connection.clone(),
            path: group_path.to_string(),
        })
    }

    /// Register a service with Avahi
    pub async fn register_service(&self, service: &ServiceRecord) -> Result<AvahiEntryGroup> {
        let group = self.create_entry_group().await?;
        group.add_service(service).await?;
        group.commit().await?;
        Ok(group)
    }
}

/// Avahi EntryGroup - represents a group of mDNS records
pub struct AvahiEntryGroup {
    connection: Connection,
    path: String,
}

impl AvahiEntryGroup {
    async fn proxy(&self) -> Result<Proxy<'_>> {
        use zbus::zvariant::ObjectPath;

        let path_ref: ObjectPath = self
            .path
            .as_str()
            .try_into()
            .context("Invalid D-Bus object path")?;

        Proxy::new(
            &self.connection,
            AVAHI_DBUS_NAME,
            path_ref,
            AVAHI_ENTRY_GROUP_INTERFACE,
        )
        .await
        .context("Failed to create EntryGroup proxy")
    }

    /// Add a service to this entry group
    pub async fn add_service(&self, service: &ServiceRecord) -> Result<()> {
        let proxy = self.proxy().await?;

        // Convert text records to D-Bus byte array format
        let txt_records: Vec<Vec<u8>> =
            service.text.iter().map(|s| s.as_bytes().to_vec()).collect();

        // Call AddService
        proxy
            .call::<_, _, ()>(
                "AddService",
                &(
                    service.interface,
                    service.protocol,
                    service.flags,
                    &service.name,
                    &service.stype,
                    &service.domain,
                    &service.host,
                    service.port,
                    txt_records,
                ),
            )
            .await
            .context("Failed to add service to Avahi")?;

        info!("Added mDNS service: {} ({})", service.name, service.stype);

        Ok(())
    }

    /// Add a raw DNS record to this entry group
    pub async fn add_record(
        &self,
        interface: i32,
        protocol: i32,
        flags: u32,
        name: &str,
        class: u16,
        rtype: u16,
        ttl: u32,
        rdata: &[u8],
    ) -> Result<()> {
        let proxy = self.proxy().await?;

        proxy
            .call::<_, _, ()>(
                "AddRecord",
                &(
                    interface,
                    protocol,
                    flags,
                    name,
                    class,
                    rtype,
                    ttl,
                    rdata.to_vec(),
                ),
            )
            .await
            .context("Failed to add record to Avahi")?;

        debug!("Added mDNS record: {} (type={})", name, rtype);

        Ok(())
    }

    /// Commit the entry group (make it visible on the network)
    pub async fn commit(&self) -> Result<()> {
        let proxy = self.proxy().await?;

        proxy
            .call::<_, _, ()>("Commit", &())
            .await
            .context("Failed to commit Avahi EntryGroup")?;

        debug!("Committed Avahi EntryGroup: {}", self.path);

        Ok(())
    }

    /// Free the entry group (remove from network)
    pub async fn free(self) -> Result<()> {
        let proxy = self.proxy().await?;

        proxy
            .call::<_, _, ()>("Free", &())
            .await
            .context("Failed to free Avahi EntryGroup")?;

        info!("Freed Avahi EntryGroup: {}", self.path);

        Ok(())
    }
}

/// Service record for mDNS advertisement
#[derive(Debug, Clone)]
pub struct ServiceRecord {
    pub interface: i32,
    pub protocol: i32,
    pub flags: u32,
    pub name: String,
    pub stype: String,
    pub domain: String,
    pub host: String,
    pub port: u16,
    pub text: Vec<String>,
}

impl ServiceRecord {
    pub fn new(name: String, stype: String) -> Self {
        Self {
            interface: super::IF_UNSPEC,
            protocol: super::PROTO_UNSPEC,
            flags: 0,
            name,
            stype,
            domain: String::new(),
            host: String::new(),
            port: 0,
            text: Vec::new(),
        }
    }

    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    pub fn with_text(mut self, text: Vec<String>) -> Self {
        self.text = text;
        self
    }

    pub fn with_host(mut self, host: String) -> Self {
        self.host = host;
        self
    }

    pub fn with_domain(mut self, domain: String) -> Self {
        self.domain = domain;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_service_record_builder() {
        let service = ServiceRecord::new("Test Service".to_string(), "_http._tcp".to_string())
            .with_port(8080)
            .with_text(vec!["path=/".to_string()]);

        assert_eq!(service.name, "Test Service");
        assert_eq!(service.port, 8080);
        assert_eq!(service.text.len(), 1);
    }
}

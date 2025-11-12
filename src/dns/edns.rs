use anyhow::Result;
use bytes::{Buf, BufMut};
use std::fmt;

/// EDNS option codes
pub const EDNS_UL: u16 = 2; // Update Lease
pub const EDNS_OWNER: u16 = 4; // Owner (Sleep Proxy Client MAC)

/// EDNS Update Lease Option
/// http://tools.ietf.org/html/draft-sekar-dns-ul-01
#[derive(Debug, Clone)]
pub struct UpdateLeaseOption {
    pub lease: u32, // Lease time in seconds
}

impl UpdateLeaseOption {
    pub fn new(lease: u32) -> Self {
        Self { lease }
    }

    pub fn from_wire(data: &[u8]) -> Result<Self> {
        if data.len() < 4 {
            anyhow::bail!("UpdateLease option too short: {} bytes", data.len());
        }

        let mut cursor = std::io::Cursor::new(data);
        let lease = cursor.get_u32();

        Ok(Self { lease })
    }

    pub fn to_wire(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(4);
        buf.put_u32(self.lease);
        buf
    }
}

/// EDNS Owner Option
/// http://tools.ietf.org/html/draft-cheshire-edns0-owner-option-00
///
/// Used by Sleep Proxy clients to indicate their MAC address
#[derive(Debug, Clone)]
pub struct OwnerOption {
    pub ver: u8,
    pub seq: u8,
    pub pmac: [u8; 6],           // Primary MAC address
    pub wmac: Option<[u8; 6]>,   // Wake MAC (if different)
    pub passwd: Option<Vec<u8>>, // Optional password
}

impl OwnerOption {
    pub fn new(ver: u8, seq: u8, pmac: [u8; 6]) -> Self {
        Self {
            ver,
            seq,
            pmac,
            wmac: None,
            passwd: None,
        }
    }

    pub fn from_wire(data: &[u8]) -> Result<Self> {
        let len = data.len();
        let mut cursor = std::io::Cursor::new(data);

        if len < 8 {
            anyhow::bail!("Owner option too short: {} bytes", len);
        }

        let ver = cursor.get_u8();
        let seq = cursor.get_u8();

        let mut pmac = [0u8; 6];
        cursor.copy_to_slice(&mut pmac);

        let wmac = if len >= 14 {
            let mut mac = [0u8; 6];
            cursor.copy_to_slice(&mut mac);
            Some(mac)
        } else {
            None
        };

        let passwd = if cursor.has_remaining() {
            let remaining = cursor.remaining();
            let mut pwd = vec![0u8; remaining];
            cursor.copy_to_slice(&mut pwd);
            Some(pwd)
        } else {
            None
        };

        Ok(Self {
            ver,
            seq,
            pmac,
            wmac,
            passwd,
        })
    }

    pub fn to_wire(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.put_u8(self.ver);
        buf.put_u8(self.seq);
        buf.put_slice(&self.pmac);

        if let Some(wmac) = &self.wmac {
            buf.put_slice(wmac);
        }

        if let Some(passwd) = &self.passwd {
            buf.put_slice(passwd);
        }

        buf
    }

    /// Get the primary MAC address as a hex string
    pub fn pmac_hex(&self) -> String {
        format!(
            "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            self.pmac[0], self.pmac[1], self.pmac[2], self.pmac[3], self.pmac[4], self.pmac[5]
        )
    }

    /// Get the primary MAC address as a formatted string with colons
    pub fn pmac_string(&self) -> String {
        format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.pmac[0], self.pmac[1], self.pmac[2], self.pmac[3], self.pmac[4], self.pmac[5]
        )
    }
}

impl fmt::Display for UpdateLeaseOption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UpdateLease({}s)", self.lease)
    }
}

impl fmt::Display for OwnerOption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Owner(ver={}, seq={}, mac={})",
            self.ver,
            self.seq,
            self.pmac_string()
        )
    }
}

/// Parse EDNS options from OPT RR RDATA
pub fn parse_edns_options(rdata: &[u8]) -> Result<Vec<EdnsOption>> {
    let mut options = Vec::new();
    let mut cursor = std::io::Cursor::new(rdata);

    while cursor.has_remaining() {
        if cursor.remaining() < 4 {
            break; // Not enough data for option header
        }

        let code = cursor.get_u16();
        let length = cursor.get_u16() as usize;

        if cursor.remaining() < length {
            anyhow::bail!("EDNS option data truncated");
        }

        let mut data = vec![0u8; length];
        cursor.copy_to_slice(&mut data);

        let option = match code {
            EDNS_UL => EdnsOption::UpdateLease(UpdateLeaseOption::from_wire(&data)?),
            EDNS_OWNER => EdnsOption::Owner(OwnerOption::from_wire(&data)?),
            _ => EdnsOption::Unknown { code, data },
        };

        options.push(option);
    }

    Ok(options)
}

#[derive(Debug, Clone)]
pub enum EdnsOption {
    UpdateLease(UpdateLeaseOption),
    Owner(OwnerOption),
    Unknown { code: u16, data: Vec<u8> },
}

impl EdnsOption {
    pub fn code(&self) -> u16 {
        match self {
            EdnsOption::UpdateLease(_) => EDNS_UL,
            EdnsOption::Owner(_) => EDNS_OWNER,
            EdnsOption::Unknown { code, .. } => *code,
        }
    }

    pub fn to_wire(&self) -> Vec<u8> {
        match self {
            EdnsOption::UpdateLease(opt) => opt.to_wire(),
            EdnsOption::Owner(opt) => opt.to_wire(),
            EdnsOption::Unknown { data, .. } => data.clone(),
        }
    }
}

impl fmt::Display for EdnsOption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EdnsOption::UpdateLease(opt) => write!(f, "{}", opt),
            EdnsOption::Owner(opt) => write!(f, "{}", opt),
            EdnsOption::Unknown { code, data } => {
                write!(f, "Unknown(code={}, {} bytes)", code, data.len())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_update_lease_wire_format() {
        let opt = UpdateLeaseOption::new(7200);
        let wire = opt.to_wire();
        assert_eq!(wire.len(), 4);

        let parsed = UpdateLeaseOption::from_wire(&wire).unwrap();
        assert_eq!(parsed.lease, 7200);
    }

    #[test]
    fn test_owner_option_wire_format() {
        let opt = OwnerOption::new(0, 21, [0xD4, 0x9A, 0x20, 0xDE, 0x9D, 0x38]);
        let wire = opt.to_wire();
        assert_eq!(wire.len(), 8); // ver + seq + 6 bytes MAC

        let parsed = OwnerOption::from_wire(&wire).unwrap();
        assert_eq!(parsed.ver, 0);
        assert_eq!(parsed.seq, 21);
        assert_eq!(parsed.pmac, [0xD4, 0x9A, 0x20, 0xDE, 0x9D, 0x38]);
        assert_eq!(parsed.pmac_hex(), "d49a20de9d38");
    }

    #[test]
    fn test_owner_option_with_wmac() {
        let mut opt = OwnerOption::new(0, 1, [0xAA; 6]);
        opt.wmac = Some([0xBB; 6]);

        let wire = opt.to_wire();
        assert_eq!(wire.len(), 14); // ver + seq + 2*6 bytes MAC

        let parsed = OwnerOption::from_wire(&wire).unwrap();
        assert_eq!(parsed.wmac, Some([0xBB; 6]));
    }
}

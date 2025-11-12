use std::fmt;
use std::str::FromStr;
use thiserror::Error;

/// Represents a MAC address (6 bytes)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MacAddress([u8; 6]);

#[derive(Error, Debug)]
pub enum MacAddressError {
    #[error("Invalid MAC address format")]
    InvalidFormat,
    #[error("Invalid hex digit in MAC address")]
    InvalidHex,
}

impl MacAddress {
    /// Creates a new MAC address from a byte array
    pub fn new(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }

    /// Returns the MAC address as a byte slice
    pub fn as_bytes(&self) -> &[u8; 6] {
        &self.0
    }

    /// Returns the MAC address as a byte array
    pub fn octets(&self) -> [u8; 6] {
        self.0
    }

    /// Parse a MAC address from a hex string (without delimiters or with : or - or .)
    pub fn from_hex_string(s: &str) -> Result<Self, MacAddressError> {
        // Remove common delimiters
        let cleaned: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();

        if cleaned.len() != 12 {
            return Err(MacAddressError::InvalidFormat);
        }

        let bytes = hex::decode(&cleaned).map_err(|_| MacAddressError::InvalidHex)?;

        let mut mac = [0u8; 6];
        mac.copy_from_slice(&bytes);
        Ok(Self(mac))
    }

    /// Returns true if this is a broadcast MAC address
    pub fn is_broadcast(&self) -> bool {
        self.0 == [0xff; 6]
    }
}

impl FromStr for MacAddress {
    type Err = MacAddressError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex_string(s)
    }
}

impl fmt::Display for MacAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

impl From<[u8; 6]> for MacAddress {
    fn from(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }
}

impl From<MacAddress> for [u8; 6] {
    fn from(mac: MacAddress) -> Self {
        mac.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mac_address_parse() {
        let mac = MacAddress::from_hex_string("aabbccddeeff").unwrap();
        assert_eq!(mac.octets(), [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);

        let mac = MacAddress::from_hex_string("aa:bb:cc:dd:ee:ff").unwrap();
        assert_eq!(mac.octets(), [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);

        let mac = MacAddress::from_hex_string("aa-bb-cc-dd-ee-ff").unwrap();
        assert_eq!(mac.octets(), [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    }

    #[test]
    fn test_mac_address_display() {
        let mac = MacAddress::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert_eq!(mac.to_string(), "aa:bb:cc:dd:ee:ff");
    }

    #[test]
    fn test_broadcast() {
        let mac = MacAddress::new([0xff; 6]);
        assert!(mac.is_broadcast());

        let mac = MacAddress::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert!(!mac.is_broadcast());
    }
}

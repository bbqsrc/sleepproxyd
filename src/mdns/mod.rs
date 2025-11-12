pub mod avahi;
pub mod handler;

pub use handler::MdnsHandler;

// Avahi protocol constants
pub const IF_UNSPEC: i32 = -1;
pub const PROTO_UNSPEC: i32 = -1; // Dual-stack

pub mod backend;
#[cfg(target_os = "linux")]
mod linux;
pub mod planner;
#[cfg(windows)]
mod windows;

pub use backend::{run_packet_engine, PacketConfig, PacketEngine, PacketError};
#[cfg(target_os = "linux")]
pub use linux::nft_available;
pub use planner::{parse_autottl, plan_packet, PacketDecision};

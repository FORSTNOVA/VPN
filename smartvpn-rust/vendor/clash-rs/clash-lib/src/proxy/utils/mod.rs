#[cfg(test)]
pub mod test_utils;

mod platform;

pub mod provider_helper;
mod proxy_connector;
mod shared_handler;
mod socket_helpers;

pub use proxy_connector::*;
pub use shared_handler::{
    OutboundHandlerRegistry, SharedOutboundHandler, direct_only_registry,
};
pub use socket_helpers::*;

/// Opt-in connection-stage timings. No addresses, URLs or credentials are recorded.
pub(crate) fn dial_stage(stage: &str) {
    static ENABLED: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
        std::env::var_os("SMARTVPN_DIAL_TIMINGS").is_some()
    });
    if *ENABLED {
        let epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock before Unix epoch")
            .as_micros();
        eprintln!("DIAL_STAGE {epoch} {:?} {stage}", tokio::task::try_id());
    }
}

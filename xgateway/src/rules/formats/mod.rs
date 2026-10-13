//! Import formats for IPv4 routing. Country/category names are case insensitive.
//! Unsupported rule types are errors; IPv6 networks are validated and skipped.

mod clash;
mod geoip;
mod geosite;
mod mmdb;

pub use clash::parse_clash;
pub use geoip::parse_geoip_dat;
pub use geosite::parse_geosite_dat;
pub use mmdb::parse_mmdb;

/// Generated from the vendored, pinned v2fly router schema.
pub(crate) mod proto {
    include!(concat!(
        env!("OUT_DIR"),
        "/v2ray.core.app.router.routercommon.rs"
    ));
}

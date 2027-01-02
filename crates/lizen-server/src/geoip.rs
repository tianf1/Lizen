//! Offline `MaxMind` DB (`.mmdb`) `GeoIP` adapter.
//!
//! Built on `maxminddb = "0.35.0"` with default features only (no `mmap`, no
//! `unsafe-str-decode`): the database is read fully into a `Vec<u8>` and the
//! crate remains 100% safe Rust.

use std::net::IpAddr;
use std::path::Path;

use lizen_domain::{GeoIpPort, GeoLocation};
use maxminddb::Reader;

/// Offline MMDB-backed [`GeoIpPort`] implementation.
#[derive(Debug)]
pub struct MmdbGeoIp {
    reader: Reader<Vec<u8>>,
}

impl MmdbGeoIp {
    /// Loads an `.mmdb` file into memory. Missing, unreadable, or corrupt
    /// files return a descriptive error string.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let reader = Reader::open_readfile(path).map_err(|error| error.to_string())?;
        Ok(Self { reader })
    }

    /// Parses an in-memory `.mmdb` buffer. Empty or corrupt buffers return a
    /// descriptive error string.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, String> {
        let reader = Reader::from_source(bytes).map_err(|error| error.to_string())?;
        Ok(Self { reader })
    }

    /// Returns the database type advertised in the metadata section
    /// (e.g. `"GeoLite2-City"`).
    #[must_use]
    pub fn database_type(&self) -> &str {
        &self.reader.metadata().database_type
    }
}

impl GeoIpPort for MmdbGeoIp {
    fn lookup(&self, ip: IpAddr) -> Option<GeoLocation> {
        let lookup = self.reader.lookup(ip.to_canonical()).ok()?;
        let city = lookup.decode::<maxminddb::geoip2::City<'_>>().ok()??;
        let country_code = city
            .country
            .iso_code
            .map(str::trim)
            .filter(|code| !code.is_empty())
            .map(str::to_ascii_uppercase);
        let city_name = city
            .city
            .names
            .english
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_owned);
        let latitude = city.location.latitude;
        let longitude = city.location.longitude;
        if country_code.is_none()
            && city_name.is_none()
            && latitude.is_none()
            && longitude.is_none()
        {
            return None;
        }
        Some(GeoLocation {
            country_code,
            city: city_name,
            latitude,
            longitude,
        })
    }

    fn is_loaded(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    #![allow(clippy::too_many_lines)]

    use super::*;
    use lizen_domain::NoopGeoIp;
    use std::net::Ipv4Addr;

    const DATA_TYPE_UTF8_STRING: u8 = 2;
    const DATA_TYPE_DOUBLE: u8 = 3;
    const DATA_TYPE_UINT16: u8 = 5;
    const DATA_TYPE_UINT32: u8 = 6;
    const DATA_TYPE_MAP: u8 = 7;
    const DATA_TYPE_UINT64: u8 = 9;
    const DATA_TYPE_ARRAY: u8 = 11;
    const METADATA_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";

    /// Writes a `MaxMind` data-field control byte plus (for extended types) the
    /// extra type byte. All test sizes are below 29 so no size continuation
    /// bytes are required.
    fn write_control(out: &mut Vec<u8>, type_num: u8, size: usize) {
        let size = u8::try_from(size).expect("small test size");
        if type_num >= 8 {
            out.push(size);
            out.push(type_num - 7);
        } else {
            out.push((type_num << 5) | size);
        }
    }

    fn encode_string(out: &mut Vec<u8>, value: &str) {
        write_control(out, DATA_TYPE_UTF8_STRING, value.len());
        out.extend_from_slice(value.as_bytes());
    }

    fn encode_double(out: &mut Vec<u8>, value: f64) {
        write_control(out, DATA_TYPE_DOUBLE, 8);
        out.extend_from_slice(&value.to_be_bytes());
    }

    fn encode_u16(out: &mut Vec<u8>, value: u16) {
        write_control(out, DATA_TYPE_UINT16, 2);
        out.extend_from_slice(&value.to_be_bytes());
    }

    fn encode_u32(out: &mut Vec<u8>, value: u32) {
        write_control(out, DATA_TYPE_UINT32, 4);
        out.extend_from_slice(&value.to_be_bytes());
    }

    fn encode_u64(out: &mut Vec<u8>, value: u64) {
        write_control(out, DATA_TYPE_UINT64, 8);
        out.extend_from_slice(&value.to_be_bytes());
    }

    fn encode_map(out: &mut Vec<u8>, entries: &[(&str, Vec<u8>)]) {
        write_control(out, DATA_TYPE_MAP, entries.len());
        for (key, value) in entries {
            encode_string(out, key);
            out.extend_from_slice(value);
        }
    }

    fn encode_array(out: &mut Vec<u8>, items: &[Vec<u8>]) {
        write_control(out, DATA_TYPE_ARRAY, items.len());
        for item in items {
            out.extend_from_slice(item);
        }
    }

    fn string_value(value: &str) -> Vec<u8> {
        let mut out = Vec::new();
        encode_string(&mut out, value);
        out
    }

    fn map_value(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_map(&mut out, entries);
        out
    }

    fn push_u24(out: &mut Vec<u8>, value: u32) {
        out.push(u8::try_from((value >> 16) & 0xff).unwrap_or(0));
        out.push(u8::try_from((value >> 8) & 0xff).unwrap_or(0));
        out.push(u8::try_from(value & 0xff).unwrap_or(0));
    }

    /// Builds a minimal compliant `MaxMind` DB v2.0 database containing one
    /// IPv4 `/24` record (`203.0.113.0/24`) with country, city and coordinates.
    fn minimal_mmdb() -> Vec<u8> {
        // Data section record: country.iso_code, city.names.en, location.
        let mut location = Vec::new();
        encode_map(
            &mut location,
            &[
                ("latitude", {
                    let mut v = Vec::new();
                    encode_double(&mut v, 37.7749);
                    v
                }),
                ("longitude", {
                    let mut v = Vec::new();
                    encode_double(&mut v, -122.4194);
                    v
                }),
            ],
        );
        let record = map_value(&[
            ("country", map_value(&[("iso_code", string_value("US"))])),
            (
                "city",
                map_value(&[("names", map_value(&[("en", string_value("San Francisco"))]))]),
            ),
            ("location", location),
        ]);
        let data_offset = 0_usize;
        let prefix_bits = 24_usize;
        let node_count = u32::try_from(prefix_bits).expect("node count");
        let no_data = node_count;
        let data_pointer = node_count + 16 + u32::try_from(data_offset).expect("data offset");

        let mut tree = Vec::with_capacity(prefix_bits * 6);
        let prefix = u32::from(Ipv4Addr::new(203, 0, 113, 0));
        for depth in 0..prefix_bits {
            let bit = (prefix >> (31 - depth)) & 1;
            let mut left = no_data;
            let mut right = no_data;
            let child = if depth + 1 == prefix_bits {
                data_pointer
            } else {
                u32::try_from(depth + 1).expect("child index")
            };
            if bit == 0 {
                left = child;
            } else {
                right = child;
            }
            push_u24(&mut tree, left);
            push_u24(&mut tree, right);
        }

        let mut db = tree;
        db.extend_from_slice(&[0_u8; 16]);
        db.extend_from_slice(&record);
        db.extend_from_slice(METADATA_MARKER);

        let mut metadata = Vec::new();
        encode_map(
            &mut metadata,
            &[
                ("binary_format_major_version", {
                    let mut v = Vec::new();
                    encode_u16(&mut v, 2);
                    v
                }),
                ("binary_format_minor_version", {
                    let mut v = Vec::new();
                    encode_u16(&mut v, 0);
                    v
                }),
                ("build_epoch", {
                    let mut v = Vec::new();
                    encode_u64(&mut v, 1_700_000_000);
                    v
                }),
                ("database_type", string_value("Test-City")),
                (
                    "description",
                    map_value(&[("en", string_value("Minimal test database"))]),
                ),
                ("ip_version", {
                    let mut v = Vec::new();
                    encode_u16(&mut v, 4);
                    v
                }),
                ("languages", {
                    let mut v = Vec::new();
                    encode_array(&mut v, &[string_value("en")]);
                    v
                }),
                ("node_count", {
                    let mut v = Vec::new();
                    encode_u32(&mut v, node_count);
                    v
                }),
                ("record_size", {
                    let mut v = Vec::new();
                    encode_u16(&mut v, 24);
                    v
                }),
            ],
        );
        db.extend_from_slice(&metadata);
        db
    }

    #[test]
    fn from_bytes_and_from_file_decode_country_city_and_coordinates() {
        let bytes = minimal_mmdb();
        let geo = MmdbGeoIp::from_bytes(bytes.clone()).expect("parse in-memory mmdb");
        assert!(geo.is_loaded());
        assert_eq!(geo.database_type(), "Test-City");

        let expected_lat = 37.7749;
        let expected_lon = -122.4194;
        for raw in ["203.0.113.5", "::ffff:203.0.113.5"] {
            let location = geo.lookup(raw.parse().expect("ip")).expect("location");
            assert_eq!(location.country_code.as_deref(), Some("US"));
            assert_eq!(location.city.as_deref(), Some("San Francisco"));
            let lat = location.latitude.expect("latitude");
            let lon = location.longitude.expect("longitude");
            assert!((lat - expected_lat).abs() < 1e-9);
            assert!((lon - expected_lon).abs() < 1e-9);
            assert_eq!(location.region_code().as_deref(), Some("US"));
            assert_eq!(location.region_label().as_deref(), Some("US/San Francisco"));
            assert_eq!(location.coordinates(), Some((lat, lon)));
        }

        // Unlisted public IP and private IPs resolve to None without error.
        for missing in ["198.51.100.1", "10.0.0.1", "192.168.1.10", "127.0.0.1"] {
            assert_eq!(
                geo.lookup(missing.parse().expect("missing ip")),
                None,
                "{missing} must not resolve"
            );
        }

        let mut path = std::env::temp_dir();
        path.push(format!(
            "lizen-geoip-test-{}-{}.mmdb",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        std::fs::write(&path, &bytes).expect("write temp mmdb");
        let from_file = MmdbGeoIp::from_file(&path).expect("parse file mmdb");
        assert_eq!(from_file.database_type(), "Test-City");
        assert_eq!(
            from_file.lookup("203.0.113.200".parse().expect("ip")),
            geo.lookup("203.0.113.200".parse().expect("ip"))
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn corrupt_empty_and_missing_files_return_clear_errors() {
        assert!(MmdbGeoIp::from_bytes(Vec::new()).is_err());
        assert!(MmdbGeoIp::from_bytes(vec![0_u8; 64]).is_err());
        assert!(MmdbGeoIp::from_bytes(b"not an mmdb file".to_vec()).is_err());

        let mut path = std::env::temp_dir();
        path.push(format!(
            "lizen-geoip-missing-{}-{}.mmdb",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        assert!(MmdbGeoIp::from_file(&path).is_err());

        let corrupt_path = std::env::temp_dir().join(format!(
            "lizen-geoip-corrupt-{}-{}.mmdb",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        std::fs::write(&corrupt_path, b"broken").expect("write corrupt file");
        assert!(MmdbGeoIp::from_file(&corrupt_path).is_err());
        let _ = std::fs::remove_file(&corrupt_path);
    }

    #[test]
    fn noop_geoip_is_never_loaded() {
        assert!(!NoopGeoIp.is_loaded());
        assert_eq!(NoopGeoIp.lookup("203.0.113.5".parse().expect("ip")), None);
    }
}

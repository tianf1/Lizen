//! Single-binary entrypoint for the Lizen server and CLI.

fn server_banner() -> String {
    let proto = lizen_proto::PROTOCOL_VERSION;
    let domain = lizen_domain::SUPPORTED_PROTOCOL_VERSION;
    let storage = lizen_storage::STORAGE_PROTOCOL_VERSION;
    let cloudfn = lizen_cloudfn::CLOUDFN_PROTOCOL_VERSION;
    let payments = lizen_payments::PAYMENTS_PROTOCOL_VERSION;
    debug_assert_eq!(proto, domain);
    debug_assert_eq!(proto, storage);
    debug_assert_eq!(proto, cloudfn);
    debug_assert_eq!(proto, payments);

    format!(
        "lizen {} (wire protocol v{})",
        env!("CARGO_PKG_VERSION"),
        proto
    )
}

fn main() {
    println!("{}", server_banner());
}

#[cfg(test)]
mod tests {
    use super::server_banner;

    #[test]
    fn banner_reports_protocol_v1() {
        let banner = server_banner();
        assert!(banner.contains("lizen 0.1.0"));
        assert!(banner.contains("wire protocol v1"));
    }
}

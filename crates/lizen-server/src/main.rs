//! Single-binary entrypoint for the Lizen server and CLI.

#[tokio::main]
async fn main() {
    let proto = lizen_proto::PROTOCOL_VERSION;
    let domain = lizen_domain::SUPPORTED_PROTOCOL_VERSION;
    let storage = lizen_storage::STORAGE_PROTOCOL_VERSION;
    let cloudfn = lizen_cloudfn::CLOUDFN_PROTOCOL_VERSION;
    let payments = lizen_payments::PAYMENTS_PROTOCOL_VERSION;
    if proto != domain || proto != storage || proto != cloudfn || proto != payments {
        eprintln!("protocol version mismatch between workspace crates");
        std::process::exit(1);
    }
    if let Err(error) = lizen_server::cli::run().await {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

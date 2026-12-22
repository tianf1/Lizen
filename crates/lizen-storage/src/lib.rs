//! Persistence layer (`SeaORM` for `SQLite` / `PostgreSQL` / `MySQL`) and
//! ephemeral `StateStore` (`InMemoryStateStore` / `RedisStateStore`).

/// Protocol version inherited from the domain boundary.
pub const STORAGE_PROTOCOL_VERSION: u8 = lizen_domain::SUPPORTED_PROTOCOL_VERSION;

#[cfg(test)]
mod tests {
    use super::STORAGE_PROTOCOL_VERSION;

    #[test]
    fn links_against_domain() {
        assert_eq!(STORAGE_PROTOCOL_VERSION, 1);
    }
}

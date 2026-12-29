//! Bounded worker pool and sandbox resource configuration.

/// Configuration for [`QuickJsCloudFnEngine`](crate::QuickJsCloudFnEngine).
#[derive(Debug, Clone)]
pub struct CloudFnEngineConfig {
    /// Number of dedicated sync OS worker threads (defaults to
    /// `available_parallelism().clamp(2, 4)`).
    pub worker_threads: usize,
    /// Maximum number of in-flight executions (queued + running). Requests
    /// beyond this bound fail immediately with `CloudFnPoolBusy`.
    pub max_in_flight: usize,
    /// `QuickJS` stack size hard limit in bytes (default `256 KiB`).
    pub max_stack_bytes: usize,
    /// Maximum serialized result size in bytes (default `64 KiB`).
    pub max_result_bytes: usize,
    /// Maximum captured `console.log` lines per invocation (default `32`).
    pub max_log_lines: usize,
    /// Maximum captured bytes per log line (default `512`).
    pub max_log_line_bytes: usize,
    /// Maximum `KV` operations per invocation (default `20`).
    pub max_kv_ops_per_call: u32,
    /// Maximum active `KV` keys per application (default `500`).
    pub max_kv_keys_per_app: u64,
    /// Maximum serialized `KV` value size in bytes (default `16 KiB`).
    pub max_kv_value_bytes: usize,
}

impl Default for CloudFnEngineConfig {
    fn default() -> Self {
        let cpus = std::thread::available_parallelism()
            .map_or(2, std::num::NonZeroUsize::get)
            .clamp(2, 4);
        Self {
            worker_threads: cpus,
            max_in_flight: 64,
            max_stack_bytes: 256 * 1024,
            max_result_bytes: 64 * 1024,
            max_log_lines: 32,
            max_log_line_bytes: 512,
            max_kv_ops_per_call: 20,
            max_kv_keys_per_app: 500,
            max_kv_value_bytes: 16 * 1024,
        }
    }
}

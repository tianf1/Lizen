//! Bounded dedicated OS-thread worker pool for synchronous `QuickJS` execution.

use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Instant;

use async_trait::async_trait;
use lizen_domain::{
    CloudFnExecOutput, CloudFnExecRequest, CloudFnPort, CloudFnRepo, DomainError, DomainResult,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

use crate::config::CloudFnEngineConfig;
use crate::sandbox::execute_sandbox;

/// Snapshot of one execution's host bridge and resource configuration.
#[derive(Clone)]
pub(crate) struct HostContext {
    pub(crate) repo: Arc<dyn CloudFnRepo>,
    pub(crate) runtime: tokio::runtime::Handle,
    /// Set by the `QuickJS` interrupt handler once the CPU deadline has passed.
    pub(crate) interrupted: Arc<AtomicBool>,
    /// Set by the bounded allocator when the per-invocation byte limit is hit.
    pub(crate) memory_exhausted: Arc<AtomicBool>,
    pub(crate) workspace_id: Uuid,
    pub(crate) app_id: Uuid,
    pub(crate) dry_run_kv: bool,
    pub(crate) deadline: Instant,
    pub(crate) timeout_ms: u32,
    pub(crate) max_kv_ops_per_call: u32,
    pub(crate) max_kv_keys_per_app: u64,
    pub(crate) max_kv_value_bytes: usize,
    pub(crate) max_log_lines: usize,
    pub(crate) max_log_line_bytes: usize,
    pub(crate) max_result_bytes: usize,
}

struct WorkerJob {
    request: CloudFnExecRequest,
    runtime: tokio::runtime::Handle,
    respond_to: tokio::sync::oneshot::Sender<DomainResult<CloudFnExecOutput>>,
    /// Held until the worker finishes (or skips) this job, so a caller that
    /// disconnects early can never release the backpressure slot while the job
    /// is still queued or burning CPU on an OS worker thread.
    _permit: OwnedSemaphorePermit,
}

/// Isolated `QuickJS` cloud function execution engine.
///
/// `QuickJS` is a synchronous C engine, so every invocation runs on a dedicated
/// named OS thread (`lizen-qjs-{i}`) instead of blocking Tokio worker threads.
/// Each invocation constructs a pristine `Runtime` + `Context`.
pub struct QuickJsCloudFnEngine {
    slots: Arc<Semaphore>,
    sender: Option<Sender<WorkerJob>>,
    workers: Vec<JoinHandle<()>>,
}

impl std::fmt::Debug for QuickJsCloudFnEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuickJsCloudFnEngine")
            .field("worker_threads", &self.workers.len())
            .field("max_in_flight", &self.slots.available_permits())
            .finish_non_exhaustive()
    }
}

impl QuickJsCloudFnEngine {
    /// Spawns the bounded worker pool. This does not require or capture a Tokio
    /// runtime context, so it is safe to construct from synchronous code.
    pub fn new(repo: &Arc<dyn CloudFnRepo>, config: CloudFnEngineConfig) -> DomainResult<Self> {
        let worker_threads = config.worker_threads.max(1);
        let max_in_flight = config.max_in_flight.max(1);
        let config = Arc::new(config);
        let (sender, receiver) = mpsc::channel::<WorkerJob>();
        let receiver = Arc::new(Mutex::new(receiver));
        let mut workers = Vec::with_capacity(worker_threads);
        for index in 0..worker_threads {
            let receiver = Arc::clone(&receiver);
            let repo = Arc::clone(repo);
            let config = Arc::clone(&config);
            let handle = std::thread::Builder::new()
                .name(format!("lizen-qjs-{index}"))
                .spawn(move || worker_loop(&receiver, &repo, &config))
                .map_err(|error| {
                    DomainError::Storage(format!(
                        "failed to spawn cloud function worker thread: {error}"
                    ))
                })?;
            workers.push(handle);
        }
        Ok(Self {
            slots: Arc::new(Semaphore::new(max_in_flight)),
            sender: Some(sender),
            workers,
        })
    }
}

impl Drop for QuickJsCloudFnEngine {
    fn drop(&mut self) {
        // Drop the sender first so idle workers observe channel closure, then
        // join every thread for a graceful shutdown.
        self.sender.take();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

fn worker_loop(
    receiver: &Arc<Mutex<Receiver<WorkerJob>>>,
    repo: &Arc<dyn CloudFnRepo>,
    config: &Arc<CloudFnEngineConfig>,
) {
    loop {
        let next = {
            let guard = receiver.lock().unwrap_or_else(PoisonError::into_inner);
            guard.recv()
        };
        let Ok(job) = next else {
            break;
        };
        // Caller already gave up while this job was queued: skip QuickJS
        // entirely and release the permit by dropping the job.
        if job.respond_to.is_closed() {
            continue;
        }
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            execute_sandbox(&job.request, repo, &job.runtime, config)
        }))
        .unwrap_or_else(|_| {
            Err(DomainError::CloudFnRuntimeError(
                "cloud function worker panicked".to_owned(),
            ))
        });
        let _ = job.respond_to.send(outcome);
    }
}

#[async_trait]
impl CloudFnPort for QuickJsCloudFnEngine {
    async fn execute(&self, request: CloudFnExecRequest) -> DomainResult<CloudFnExecOutput> {
        // O(1) backpressure: reject immediately when all slots are occupied.
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| DomainError::CloudFnPoolBusy)?;
        let sender = self.sender.as_ref().ok_or(DomainError::CloudFnPoolBusy)?;
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| {
            DomainError::CloudFnRuntimeError(
                "cloud function execution requires a Tokio runtime".to_owned(),
            )
        })?;
        let (respond_to, response) = tokio::sync::oneshot::channel();
        sender
            .send(WorkerJob {
                request,
                runtime,
                respond_to,
                _permit: permit,
            })
            .map_err(|_| DomainError::CloudFnPoolBusy)?;
        response.await.map_err(|_| {
            DomainError::CloudFnRuntimeError(
                "cloud function worker terminated unexpectedly".to_owned(),
            )
        })?
    }
}

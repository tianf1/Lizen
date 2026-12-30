#![allow(elided_lifetimes_in_paths)]

//! One-shot `QuickJS` execution: a fresh `Runtime` + `Context` per invocation,
//! byte-level memory hard limit, stack cap, CPU interrupt deadline, and the
//! controlled `lizen.env` / `lizen.ctx` / `lizen.kv` / `console.log` host API.

use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use lizen_domain::{
    valid_cloud_kv_key, CloudFnExecOutput, CloudFnExecRequest, CloudKvEntry, DomainError,
    DomainResult, CLOUD_KV_MAX_TTL_SECS,
};
use rquickjs::function::Rest;
use rquickjs::{Context, Ctx, Exception, Function, Object, Runtime, Value};

use crate::allocator::TrackingAllocator;
use crate::config::CloudFnEngineConfig;
use crate::HostContext;

/// Executes one cloud function invocation synchronously on the calling worker
/// thread. Always creates and drops a pristine `Runtime` + `Context`.
pub(crate) fn execute_sandbox(
    request: &CloudFnExecRequest,
    repo: &std::sync::Arc<dyn lizen_domain::CloudFnRepo>,
    runtime_handle: &tokio::runtime::Handle,
    config: &CloudFnEngineConfig,
) -> DomainResult<CloudFnExecOutput> {
    let started = Instant::now();
    let memory_limit_mb = request.memory_limit_mb.clamp(1, 32);
    let memory_limit_bytes = usize::try_from(memory_limit_mb)
        .unwrap_or(1)
        .saturating_mul(1024 * 1024);
    let timeout_ms = u32::try_from(request.timeout_ms.clamp(10, 2_000)).unwrap_or(100);
    let deadline = started + Duration::from_millis(u64::from(timeout_ms));

    let memory_exhausted = Arc::new(AtomicBool::new(false));
    let runtime = Runtime::new_with_alloc(TrackingAllocator::new(
        memory_limit_bytes,
        Arc::clone(&memory_exhausted),
    ))
    .map_err(|error| {
        if matches!(error, rquickjs::Error::Allocation) {
            DomainError::CloudFnMemoryLimitExceeded
        } else {
            DomainError::CloudFnRuntimeError(format!("failed to create QuickJS runtime: {error}"))
        }
    })?;
    // The byte limit is enforced by `TrackingAllocator` (a custom `QuickJS`
    // allocator makes the built-in `set_memory_limit` a no-op and lets us
    // record allocation failures reliably).
    runtime.set_max_stack_size(config.max_stack_bytes);
    let interrupt_deadline = deadline;
    let interrupted = Arc::new(AtomicBool::new(false));
    let interrupt_flag = Arc::clone(&interrupted);
    runtime.set_interrupt_handler(Some(Box::new(move || {
        if Instant::now() >= interrupt_deadline {
            interrupt_flag.store(true, Ordering::Release);
            true
        } else {
            false
        }
    })));

    let context = Context::full(&runtime).map_err(|error| {
        if matches!(error, rquickjs::Error::Allocation) {
            DomainError::CloudFnMemoryLimitExceeded
        } else {
            DomainError::CloudFnRuntimeError(format!("failed to create QuickJS context: {error}"))
        }
    })?;

    let sandbox_host = HostContext {
        repo: std::sync::Arc::clone(repo),
        runtime: runtime_handle.clone(),
        interrupted,
        memory_exhausted,
        workspace_id: request.workspace_id,
        app_id: request.app_id,
        dry_run_kv: request.dry_run_kv,
        deadline,
        timeout_ms,
        max_kv_ops_per_call: config.max_kv_ops_per_call,
        max_kv_keys_per_app: config.max_kv_keys_per_app,
        max_kv_value_bytes: config.max_kv_value_bytes,
        max_log_lines: config.max_log_lines,
        max_log_line_bytes: config.max_log_line_bytes,
        max_result_bytes: config.max_result_bytes,
    };

    let mut output = context.with(|ctx| execute_in_context(&ctx, request, &sandbox_host))?;
    output.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(output)
}

struct HostState {
    kv_ops: u32,
    overlay: HashMap<String, Option<CloudKvEntry>>,
    logs: Vec<String>,
    fatal: Option<DomainError>,
}

enum OverlayHit {
    Deleted,
    Entry(CloudKvEntry),
    Miss,
}

fn execute_in_context(
    ctx: &Ctx<'_>,
    request: &CloudFnExecRequest,
    host: &HostContext,
) -> DomainResult<CloudFnExecOutput> {
    let state = Rc::new(RefCell::new(HostState {
        kv_ops: 0,
        overlay: HashMap::new(),
        logs: Vec::new(),
        fatal: None,
    }));

    if let Err(error) = inject_host_apis(ctx, request, host, &state) {
        return Err(map_rquickjs_error(ctx, &error, host, &state));
    }

    if let Err(error) = ctx.eval::<Value, _>(request.code_js.as_str()) {
        return Err(map_rquickjs_error(ctx, &error, host, &state));
    }

    let main_value: Value = match ctx.globals().get("main") {
        Ok(value) => value,
        Err(error) => {
            let mapped = map_rquickjs_error(ctx, &error, host, &state);
            return Err(mapped);
        }
    };
    let Some(main_fn) = main_value.into_function() else {
        return Err(DomainError::CloudFnRuntimeError(
            "cloud function must define function main(args)".to_owned(),
        ));
    };

    let args_json = serde_json::to_string(&request.args).map_err(|error| {
        DomainError::CloudFnRuntimeError(format!("failed to serialize args: {error}"))
    })?;
    let args_value = match ctx.json_parse(args_json) {
        Ok(value) => value,
        Err(error) => return Err(map_rquickjs_error(ctx, &error, host, &state)),
    };
    let returned: Value = match main_fn.call((args_value,)) {
        Ok(value) => value,
        Err(error) => return Err(map_rquickjs_error(ctx, &error, host, &state)),
    };

    // Explicitly reject async / thenable results instead of running a
    // half-baked event loop.
    let async_error = || {
        DomainError::CloudFnRuntimeError(
            "async main() is not supported; return a synchronous JSON value".to_owned(),
        )
    };
    if returned.is_promise() {
        return Err(async_error());
    }
    if let Some(object) = returned.as_object() {
        match object.get::<_, Value>("then") {
            Ok(then) => {
                if then.is_function() {
                    return Err(async_error());
                }
            }
            Err(error) => return Err(map_rquickjs_error(ctx, &error, host, &state)),
        }
    }

    let result = serialize_result(ctx, &returned, host, &state)?;

    let (logs, kv_ops, fatal) = {
        let mut guard = state.borrow_mut();
        (guard.logs.clone(), guard.kv_ops, guard.fatal.take())
    };
    if let Some(error) = fatal {
        return Err(error);
    }
    Ok(CloudFnExecOutput {
        result,
        logs,
        duration_ms: 0,
        kv_ops,
    })
}

fn serialize_result<'js>(
    ctx: &Ctx<'js>,
    returned: &Value<'js>,
    host: &HostContext,
    state: &Rc<RefCell<HostState>>,
) -> DomainResult<serde_json::Value> {
    if returned.is_undefined() {
        return Ok(serde_json::Value::Null);
    }
    let stringified = match ctx.json_stringify(returned.clone()) {
        Ok(Some(text)) => {
            // Measure the serialized result in the QuickJS heap before any
            // host allocation: `to_string()` would copy the full string to the
            // Rust heap, so an oversize result is rejected with zero host
            // `String` allocation.
            let cstr = match text.clone().to_cstring() {
                Ok(cstr) => cstr,
                Err(error) => return Err(map_rquickjs_error(ctx, &error, host, state)),
            };
            if cstr.len() > host.max_result_bytes {
                return Err(DomainError::CloudFnRuntimeError(format!(
                    "cloud function result exceeds {} bytes",
                    host.max_result_bytes
                )));
            }
            drop(cstr);
            match text.to_string() {
                Ok(text) => text,
                Err(error) => {
                    return Err(DomainError::CloudFnRuntimeError(format!(
                        "failed to encode result: {error}"
                    )));
                }
            }
        }
        Ok(None) => {
            return Err(DomainError::CloudFnRuntimeError(
                "cloud function result is not JSON-serializable".to_owned(),
            ));
        }
        Err(error) => return Err(map_rquickjs_error(ctx, &error, host, state)),
    };
    serde_json::from_str::<serde_json::Value>(&stringified)
        .map_err(|error| DomainError::CloudFnRuntimeError(format!("invalid JSON result: {error}")))
}

fn inject_host_apis<'js>(
    ctx: &Ctx<'js>,
    request: &CloudFnExecRequest,
    host: &HostContext,
    state: &Rc<RefCell<HostState>>,
) -> rquickjs::Result<()> {
    let lizen = Object::new(ctx.clone())?;

    let env = Object::new(ctx.clone())?;
    for (key, value) in &request.env {
        env.set(key.as_str(), value.as_str())?;
    }
    freeze(ctx, &env)?;
    lizen.set("env", env)?;

    let context_json = serde_json::to_string(&request.ctx)
        .map_err(|error| Exception::throw_internal(ctx, &format!("invalid ctx: {error}")))?;
    let context_value = ctx.json_parse(context_json)?;
    let context_object = context_value
        .into_object()
        .ok_or_else(|| Exception::throw_internal(ctx, "context is not an object"))?;
    freeze(ctx, &context_object)?;
    lizen.set("ctx", context_object)?;

    let kv = Object::new(ctx.clone())?;
    let get_state = Rc::clone(state);
    let get_host = host.clone();
    let get_fn = Function::new(
        ctx.clone(),
        move |ctx: Ctx<'js>, args: Rest<Value<'js>>| -> rquickjs::Result<Value<'js>> {
            kv_get(&ctx, &args, &get_state, &get_host)
        },
    )?;
    let set_state = Rc::clone(state);
    let set_host = host.clone();
    let set_fn = Function::new(
        ctx.clone(),
        move |ctx: Ctx<'js>, args: Rest<Value<'js>>| -> rquickjs::Result<Value<'js>> {
            kv_set(&ctx, &args, &set_state, &set_host)
        },
    )?;
    let del_state = Rc::clone(state);
    let del_host = host.clone();
    let del_fn = Function::new(
        ctx.clone(),
        move |ctx: Ctx<'js>, args: Rest<Value<'js>>| -> rquickjs::Result<Value<'js>> {
            kv_del(&ctx, &args, &del_state, &del_host)
        },
    )?;
    kv.set("get", get_fn)?;
    kv.set("set", set_fn)?;
    kv.set("del", del_fn)?;
    freeze(ctx, &kv)?;
    lizen.set("kv", kv)?;

    freeze(ctx, &lizen)?;
    ctx.globals().set("lizen", lizen)?;

    let console = Object::new(ctx.clone())?;
    let log_state = Rc::clone(state);
    let log_host = host.clone();
    let log_fn = Function::new(
        ctx.clone(),
        move |ctx: Ctx<'js>, args: Rest<Value<'js>>| -> rquickjs::Result<()> {
            console_log(&ctx, &args, &log_state, &log_host)
        },
    )?;
    console.set("log", log_fn)?;
    freeze(ctx, &console)?;
    ctx.globals().set("console", console)?;
    Ok(())
}

fn freeze<'js>(ctx: &Ctx<'js>, object: &Object<'js>) -> rquickjs::Result<()> {
    let object_ctor: Function<'js> = ctx.globals().get("Object")?;
    let freeze_fn: Function<'js> = object_ctor.get("freeze")?;
    let _: Value<'js> = freeze_fn.call((object.clone(),))?;
    Ok(())
}

fn expect_string<'js>(
    ctx: &Ctx<'js>,
    value: Option<&Value<'js>>,
    message: &str,
) -> rquickjs::Result<String> {
    let Some(value) = value else {
        return Err(Exception::throw_type(ctx, message));
    };
    if !value.is_string() {
        return Err(Exception::throw_type(ctx, message));
    }
    value
        .as_string()
        .and_then(|text| text.to_string().ok())
        .ok_or_else(|| Exception::throw_type(ctx, message))
}

fn begin_kv_op(
    ctx: &Ctx<'_>,
    state: &Rc<RefCell<HostState>>,
    host: &HostContext,
) -> rquickjs::Result<()> {
    let mut guard = state.borrow_mut();
    if guard.kv_ops >= host.max_kv_ops_per_call {
        return Err(Exception::throw_range(
            ctx,
            &format!(
                "kv operation limit exceeded: max {} per call",
                host.max_kv_ops_per_call
            ),
        ));
    }
    guard.kv_ops = guard.kv_ops.saturating_add(1);
    Ok(())
}

fn kv_get<'js>(
    ctx: &Ctx<'js>,
    args: &Rest<Value<'js>>,
    state: &Rc<RefCell<HostState>>,
    host: &HostContext,
) -> rquickjs::Result<Value<'js>> {
    let key = expect_string(ctx, args.0.first(), "lizen.kv.get: key must be a string")?;
    if !valid_cloud_kv_key(&key) {
        return Err(Exception::throw_range(
            ctx,
            "kv key must be 1..=128 characters without control characters",
        ));
    }
    begin_kv_op(ctx, state, host)?;
    let now_ms = lizen_domain::now_ms();

    let hit = {
        let guard = state.borrow();
        match guard.overlay.get(&key) {
            Some(None) => OverlayHit::Deleted,
            Some(Some(entry)) => OverlayHit::Entry(entry.clone()),
            None => OverlayHit::Miss,
        }
    };
    match hit {
        OverlayHit::Deleted => return Ok(Value::new_null(ctx.clone())),
        OverlayHit::Entry(entry) => {
            if entry.expires_at_ms.is_some_and(|expires| expires <= now_ms) {
                return Ok(Value::new_null(ctx.clone()));
            }
            return ctx.json_parse(entry.kv_value_json);
        }
        OverlayHit::Miss => {}
    }

    match bridge(
        host,
        host.repo
            .get_cloud_kv(host.workspace_id, host.app_id, &key, now_ms),
    ) {
        Ok(Some(entry)) => ctx.json_parse(entry.kv_value_json),
        Ok(None) => Ok(Value::new_null(ctx.clone())),
        Err(error) => {
            state.borrow_mut().fatal.get_or_insert(error);
            Err(Exception::throw_message(ctx, "lizen.kv.get failed"))
        }
    }
}

fn kv_set<'js>(
    ctx: &Ctx<'js>,
    args: &Rest<Value<'js>>,
    state: &Rc<RefCell<HostState>>,
    host: &HostContext,
) -> rquickjs::Result<Value<'js>> {
    let key = expect_string(ctx, args.0.first(), "lizen.kv.set: key must be a string")?;
    if !valid_cloud_kv_key(&key) {
        return Err(Exception::throw_range(
            ctx,
            "kv key must be 1..=128 characters without control characters",
        ));
    }
    let Some(value) = args.0.get(1) else {
        return Err(Exception::throw_type(
            ctx,
            "lizen.kv.set: value is required",
        ));
    };
    let Some(serialized) = ctx.json_stringify(value.clone())? else {
        return Err(Exception::throw_type(
            ctx,
            "kv value is not JSON-serializable",
        ));
    };
    // Check the byte length in the QuickJS heap first so oversize values are
    // rejected without copying them onto the Rust heap.
    let cstr = serialized.clone().to_cstring()?;
    if cstr.len() > host.max_kv_value_bytes {
        return Err(Exception::throw_range(
            ctx,
            &format!("kv value exceeds {} bytes", host.max_kv_value_bytes),
        ));
    }
    drop(cstr);
    let value_json = serialized.to_string()?;

    let ttl_secs = match args.0.get(2) {
        None => None,
        Some(ttl) if ttl.is_undefined() || ttl.is_null() => None,
        Some(ttl) => {
            if !ttl.is_number() {
                return Err(Exception::throw_type(
                    ctx,
                    "ttlSec must be an integer between 1 and 31536000",
                ));
            }
            let number = ttl.as_number().unwrap_or(f64::NAN);
            let max_ttl_secs = f64::from(u32::try_from(CLOUD_KV_MAX_TTL_SECS).unwrap_or(u32::MAX));
            if !number.is_finite() || number.fract() != 0.0 || number < 1.0 || number > max_ttl_secs
            {
                return Err(Exception::throw_range(
                    ctx,
                    "ttlSec must be an integer between 1 and 31536000",
                ));
            }
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            Some(number as u64)
        }
    };

    begin_kv_op(ctx, state, host)?;
    let now_ms = lizen_domain::now_ms();
    let expires_at_ms = ttl_secs.map(|secs| {
        let millis = i64::try_from(secs)
            .unwrap_or(i64::MAX / 1_000)
            .saturating_mul(1_000);
        now_ms.saturating_add(millis)
    });
    let entry = CloudKvEntry {
        workspace_id: host.workspace_id,
        app_id: host.app_id,
        kv_key: key.clone(),
        kv_value_json: value_json,
        expires_at_ms,
        updated_at_ms: now_ms,
    };

    if host.dry_run_kv {
        state.borrow_mut().overlay.insert(key, Some(entry));
        return Ok(Value::new_undefined(ctx.clone()));
    }

    match bridge(
        host,
        host.repo
            .set_cloud_kv(&entry, host.max_kv_keys_per_app, now_ms),
    ) {
        Ok(_) => Ok(Value::new_undefined(ctx.clone())),
        Err(error) => {
            state.borrow_mut().fatal.get_or_insert(error);
            Err(Exception::throw_message(ctx, "lizen.kv.set failed"))
        }
    }
}

fn kv_del<'js>(
    ctx: &Ctx<'js>,
    args: &Rest<Value<'js>>,
    state: &Rc<RefCell<HostState>>,
    host: &HostContext,
) -> rquickjs::Result<Value<'js>> {
    let key = expect_string(ctx, args.0.first(), "lizen.kv.del: key must be a string")?;
    if !valid_cloud_kv_key(&key) {
        return Err(Exception::throw_range(
            ctx,
            "kv key must be 1..=128 characters without control characters",
        ));
    }
    begin_kv_op(ctx, state, host)?;
    let now_ms = lizen_domain::now_ms();

    if host.dry_run_kv {
        let hit = {
            let guard = state.borrow();
            match guard.overlay.get(&key) {
                Some(None) => OverlayHit::Deleted,
                Some(Some(entry)) => OverlayHit::Entry(entry.clone()),
                None => OverlayHit::Miss,
            }
        };
        match hit {
            OverlayHit::Deleted => return Ok(Value::new_bool(ctx.clone(), false)),
            OverlayHit::Entry(entry) => {
                let existed = entry.expires_at_ms.is_none_or(|expires| expires > now_ms);
                if existed {
                    state.borrow_mut().overlay.insert(key, None);
                }
                return Ok(Value::new_bool(ctx.clone(), existed));
            }
            OverlayHit::Miss => {}
        }
        return match bridge(
            host,
            host.repo
                .get_cloud_kv(host.workspace_id, host.app_id, &key, now_ms),
        ) {
            Ok(Some(_)) => {
                state.borrow_mut().overlay.insert(key, None);
                Ok(Value::new_bool(ctx.clone(), true))
            }
            Ok(None) => Ok(Value::new_bool(ctx.clone(), false)),
            Err(error) => {
                state.borrow_mut().fatal.get_or_insert(error);
                Err(Exception::throw_message(ctx, "lizen.kv.del failed"))
            }
        };
    }

    match bridge(
        host,
        host.repo
            .delete_cloud_kv(host.workspace_id, host.app_id, &key),
    ) {
        Ok(deleted) => Ok(Value::new_bool(ctx.clone(), deleted)),
        Err(error) => {
            state.borrow_mut().fatal.get_or_insert(error);
            Err(Exception::throw_message(ctx, "lizen.kv.del failed"))
        }
    }
}

fn console_log<'js>(
    ctx: &Ctx<'js>,
    args: &Rest<Value<'js>>,
    state: &Rc<RefCell<HostState>>,
    host: &HostContext,
) -> rquickjs::Result<()> {
    if state.borrow().logs.len() >= host.max_log_lines {
        return Ok(());
    }
    let mut line = String::new();
    for (index, value) in args.0.iter().enumerate() {
        // Bound both wall-clock time and host heap growth on every iteration:
        // a huge argument list of shared JS strings must neither bypass the
        // deadline nor force gigabytes of Rust-side copies.
        if Instant::now() >= host.deadline {
            host.interrupted.store(true, Ordering::Release);
            return Err(rquickjs::Error::Exception);
        }
        if line.len() >= host.max_log_line_bytes {
            break;
        }
        if index > 0 && line.len() < host.max_log_line_bytes {
            line.push(' ');
        }
        let remaining = host.max_log_line_bytes.saturating_sub(line.len());
        if remaining == 0 {
            break;
        }
        line.push_str(&format_js_value(ctx, value, host, remaining)?);
    }
    let mut guard = state.borrow_mut();
    if guard.logs.len() < host.max_log_lines {
        guard
            .logs
            .push(truncate_utf8(&line, host.max_log_line_bytes));
    }
    Ok(())
}

fn format_js_value<'js>(
    ctx: &Ctx<'js>,
    value: &Value<'js>,
    host: &HostContext,
    remaining: usize,
) -> rquickjs::Result<String> {
    if value.is_undefined() {
        Ok("undefined".to_owned())
    } else if value.is_null() {
        Ok("null".to_owned())
    } else if value.is_string() {
        let Some(text) = value.as_string() else {
            return Ok("[string]".to_owned());
        };
        // `to_cstring()` keeps the buffer inside the QuickJS allocator quota;
        // only a bounded prefix is ever copied onto the Rust heap.
        let cstr = text.clone().to_cstring()?;
        Ok(bounded_string_prefix(cstr.as_bytes(), remaining))
    } else if value.is_bool() {
        Ok(value
            .as_bool()
            .map_or_else(|| "false".to_owned(), |flag| flag.to_string()))
    } else if value.is_number() {
        Ok(value
            .as_number()
            .map_or_else(|| "NaN".to_owned(), format_number))
    } else {
        match ctx.json_stringify(value.clone()) {
            Ok(Some(serialized)) => {
                let cstr = serialized.to_cstring()?;
                Ok(bounded_string_prefix(cstr.as_bytes(), remaining))
            }
            Ok(None) => Ok("[unserializable]".to_owned()),
            Err(error) => {
                // Hard interrupts and allocation failures must abort the call
                // (and leave the pending exception intact for the outer
                // mapper), never silently fall back to a placeholder.
                if host.interrupted.load(Ordering::Acquire)
                    || host.memory_exhausted.load(Ordering::Acquire)
                    || matches!(error, rquickjs::Error::Allocation)
                {
                    return Err(error);
                }
                // Ordinary JS exceptions (e.g. circular structures, throwing
                // getters) are cleared and downgraded to a placeholder — unless
                // the pending exception is uncatchable (OOM), in which case it
                // is re-raised as an allocation failure.
                let pending = ctx.catch();
                if pending.is_uncatchable_error() {
                    return Err(rquickjs::Error::Allocation);
                }
                Ok("[unserializable]".to_owned())
            }
        }
    }
}

fn bounded_string_prefix(bytes: &[u8], remaining: usize) -> String {
    // Include up to 3 extra bytes so a multi-byte UTF-8 scalar cut at the
    // boundary becomes a replacement character instead of losing the prefix,
    // then enforce the exact byte budget.
    let limit = remaining.saturating_add(3).min(bytes.len());
    let lossy = String::from_utf8_lossy(&bytes[..limit]);
    truncate_utf8(&lossy, remaining)
}

fn format_number(number: f64) -> String {
    if number == 0.0 {
        "0".to_owned()
    } else {
        format!("{number}")
    }
}

fn bridge<F, T>(host: &HostContext, future: F) -> DomainResult<T>
where
    F: Future<Output = DomainResult<T>>,
{
    let remaining = host.deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(DomainError::CloudFnTimeout {
            timeout_ms: host.timeout_ms,
        });
    }
    let joined = host
        .runtime
        .block_on(async { tokio::time::timeout(remaining, future).await });
    match joined {
        Ok(result) => result,
        Err(_) => Err(DomainError::CloudFnTimeout {
            timeout_ms: host.timeout_ms,
        }),
    }
}

fn map_rquickjs_error(
    ctx: &Ctx<'_>,
    error: &rquickjs::Error,
    host: &HostContext,
    state: &Rc<RefCell<HostState>>,
) -> DomainError {
    let caught = ctx.catch();
    let fatal = state.borrow_mut().fatal.take();
    let did_interrupt = host.interrupted.load(Ordering::Acquire);
    if did_interrupt || matches!(&fatal, Some(DomainError::CloudFnTimeout { .. })) {
        return DomainError::CloudFnTimeout {
            timeout_ms: host.timeout_ms,
        };
    }
    let message = caught_message(ctx, &caught);
    if host.interrupted.load(Ordering::Acquire) {
        return DomainError::CloudFnTimeout {
            timeout_ms: host.timeout_ms,
        };
    }
    let lower = message.to_ascii_lowercase();
    // QuickJS raises an uncatchable OOM error; an uncatchable exception that
    // did not come from our interrupt handler is therefore OOM. Under severe
    // memory pressure QuickJS cannot even allocate the InternalError object
    // and throws the `JS_NULL` sentinel instead. The bounded allocator records
    // that failure, so OOM detection never relies on a null/undefined
    // exception value: `throw null;` and `throw undefined;` are ordinary
    // script errors.
    let memory_exhausted = host.memory_exhausted.load(Ordering::Acquire);
    if matches!(error, rquickjs::Error::Allocation)
        || lower.contains("out of memory")
        || (caught.is_uncatchable_error() && !did_interrupt)
        || memory_exhausted
    {
        return DomainError::CloudFnMemoryLimitExceeded;
    }
    if let Some(fatal) = fatal {
        return fatal;
    }
    let detail = if message.is_empty() {
        error.to_string()
    } else {
        message
    };
    DomainError::CloudFnRuntimeError(truncate_utf8(&detail, 1024))
}

fn caught_message<'js>(ctx: &Ctx<'js>, value: &Value<'js>) -> String {
    if value.is_undefined() || value.is_null() {
        return String::new();
    }
    if value.is_string() {
        return value
            .as_string()
            .and_then(|text| text.to_string_lossy().ok())
            .unwrap_or_default();
    }
    if value.is_bool() {
        return value
            .as_bool()
            .map_or_else(String::new, |flag| flag.to_string());
    }
    if value.is_number() {
        return value.as_number().map_or_else(String::new, format_number);
    }
    if value.is_object() {
        if let Some(object) = value.clone().into_object() {
            if let Some(exception) = Exception::from_object(object) {
                if let Some(message) = exception.message() {
                    return message;
                }
            }
        }
    }
    if let Ok(Some(serialized)) = ctx.json_stringify(value.clone()) {
        if let Ok(text) = serialized.to_string() {
            return text;
        }
    }
    "[exception]".to_owned()
}

fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

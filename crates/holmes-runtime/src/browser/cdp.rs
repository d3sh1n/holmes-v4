//! Lightweight JSON-RPC 2.0 `sessionId`-multiplexed Chrome DevTools Protocol (CDP) client.
//!
//! Built directly on `tokio-tungstenite` without heavy generated protocol crates (`chromiumoxide_pdl`)
//! so browser version upgrades with newly added enum variants or fields never break deserialization.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;

use crate::{Result, RuntimeError};

/// Default timeout for a single CDP RPC call.
pub const DEFAULT_CDP_CALL_TIMEOUT: Duration = Duration::from_secs(15);
/// Timeout when establishing the loopback WebSocket handshake to Chromium.
pub const DEFAULT_CDP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Broadcast event tuple: `(session_id, method, params)`.
pub type CdpEvent = (Option<String>, String, Value);

type PendingMap = HashMap<u64, oneshot::Sender<std::result::Result<Value, String>>>;

struct CdpClientInner {
    ws_url: String,
    next_id: AtomicU64,
    pending: Mutex<PendingMap>,
    write_tx: mpsc::UnboundedSender<Message>,
    events_tx: broadcast::Sender<CdpEvent>,
    closed: AtomicBool,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

/// Multiplexed async CDP WebSocket client supporting browser-level and target `sessionId` calls.
#[derive(Clone)]
pub struct CdpClient {
    inner: Arc<CdpClientInner>,
}

impl CdpClient {
    /// Connect to a `ws://127.0.0.1:<port>/...` CDP endpoint (either a spawned headless Chromium
    /// instance or a deterministic loopback mock server in unit tests).
    pub async fn connect(ws_url: &str) -> Result<Self> {
        Self::connect_with_timeout(ws_url, DEFAULT_CDP_CONNECT_TIMEOUT).await
    }

    pub async fn connect_with_timeout(ws_url: &str, connect_timeout: Duration) -> Result<Self> {
        let trimmed = ws_url.trim();
        let parsed = url::Url::parse(trimmed).map_err(|e| {
            RuntimeError::Sandbox(format!("invalid CDP WebSocket URL '{trimmed}': {e}"))
        })?;
        if !matches!(parsed.scheme(), "ws" | "wss") {
            return Err(RuntimeError::Denied(format!(
                "CDP endpoint must use ws:// or wss:// scheme (got '{}')",
                parsed.scheme()
            )));
        }
        let host = parsed.host_str().unwrap_or("");
        if !matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]") {
            return Err(RuntimeError::Denied(format!(
                "CDP endpoint must bind to loopback (got '{host}')"
            )));
        }

        let (ws_stream, _) =
            tokio::time::timeout(connect_timeout, tokio_tungstenite::connect_async(trimmed))
                .await
                .map_err(|_| {
                    RuntimeError::Sandbox(format!(
                        "timed out connecting to CDP endpoint '{trimmed}'"
                    ))
                })?
                .map_err(|e| {
                    RuntimeError::Sandbox(format!(
                        "failed to connect to CDP endpoint '{trimmed}': {e}"
                    ))
                })?;

        let (mut ws_sink, mut ws_source) = ws_stream.split();
        let (write_tx, mut write_rx) = mpsc::unbounded_channel::<Message>();
        let (events_tx, _) = broadcast::channel::<CdpEvent>(1024);

        let inner = Arc::new(CdpClientInner {
            ws_url: trimmed.to_string(),
            next_id: AtomicU64::new(1),
            pending: Mutex::new(HashMap::new()),
            write_tx,
            events_tx,
            closed: AtomicBool::new(false),
            tasks: Mutex::new(Vec::with_capacity(2)),
        });

        let writer_inner = Arc::clone(&inner);
        let writer_task = tokio::spawn(async move {
            while let Some(msg) = write_rx.recv().await {
                let is_close = matches!(msg, Message::Close(_));
                if ws_sink.send(msg).await.is_err() {
                    break;
                }
                if is_close {
                    break;
                }
            }
            writer_inner.closed.store(true, Ordering::Release);
            let _ = ws_sink.close().await;
        });

        let reader_inner = Arc::clone(&inner);
        let reader_task = tokio::spawn(async move {
            while let Some(frame_res) = ws_source.next().await {
                let frame = match frame_res {
                    Ok(f) => f,
                    Err(_) => break,
                };
                let raw_bytes = match frame {
                    Message::Text(txt) => txt.into_bytes(),
                    Message::Binary(bin) => bin,
                    Message::Ping(payload) => {
                        let _ = reader_inner.write_tx.send(Message::Pong(payload));
                        continue;
                    }
                    Message::Pong(_) | Message::Frame(_) => continue,
                    Message::Close(_) => break,
                };
                let Ok(val) = serde_json::from_slice::<Value>(&raw_bytes) else {
                    continue;
                };
                if let Some(id) = val.get("id").and_then(Value::as_u64) {
                    let waiter = reader_inner
                        .pending
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&id);
                    if let Some(tx) = waiter {
                        if let Some(err_obj) = val.get("error").filter(|v| !v.is_null()) {
                            let msg = err_obj
                                .get("message")
                                .and_then(Value::as_str)
                                .map(|m| {
                                    if let Some(data) = err_obj.get("data").and_then(Value::as_str)
                                    {
                                        format!("{m} ({data})")
                                    } else {
                                        m.to_string()
                                    }
                                })
                                .unwrap_or_else(|| err_obj.to_string());
                            let _ = tx.send(Err(msg));
                        } else {
                            let result = val.get("result").cloned().unwrap_or_else(|| json!({}));
                            let _ = tx.send(Ok(result));
                        }
                    }
                } else if let Some(method) = val.get("method").and_then(Value::as_str) {
                    let session_id = val
                        .get("sessionId")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                    let params = val.get("params").cloned().unwrap_or_else(|| json!({}));
                    let _ = reader_inner
                        .events_tx
                        .send((session_id, method.to_string(), params));
                }
            }

            reader_inner.closed.store(true, Ordering::Release);
            let drained: PendingMap = std::mem::take(
                &mut *reader_inner
                    .pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()),
            );
            for (_, tx) in drained {
                let _ = tx.send(Err("CDP WebSocket connection closed".into()));
            }
        });

        {
            let mut tasks = inner.tasks.lock().unwrap_or_else(|e| e.into_inner());
            tasks.push(writer_task);
            tasks.push(reader_task);
        }

        Ok(Self { inner })
    }

    pub fn ws_url(&self) -> &str {
        &self.inner.ws_url
    }

    pub fn is_alive(&self) -> bool {
        !self.inner.closed.load(Ordering::Acquire)
    }

    /// Subscribe to incoming CDP events `(session_id, method, params)`.
    pub fn subscribe_events(&self) -> broadcast::Receiver<CdpEvent> {
        self.inner.events_tx.subscribe()
    }

    /// Invoke a CDP JSON-RPC method with the default timeout (`15s`).
    pub async fn call(
        &self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
    ) -> Result<Value> {
        self.call_with_timeout(method, params, session_id, DEFAULT_CDP_CALL_TIMEOUT)
            .await
    }

    /// Invoke a CDP JSON-RPC method with an explicit per-call timeout.
    pub async fn call_with_timeout(
        &self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
        timeout: Duration,
    ) -> Result<Value> {
        if !self.is_alive() {
            return Err(RuntimeError::Sandbox(format!(
                "CDP client is closed while calling '{method}'"
            )));
        }
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let mut payload = serde_json::Map::with_capacity(4);
        payload.insert("id".into(), json!(id));
        payload.insert("method".into(), json!(method));
        payload.insert(
            "params".into(),
            if params.is_object() {
                params
            } else {
                json!({})
            },
        );
        if let Some(sid) = session_id.filter(|s| !s.is_empty()) {
            payload.insert("sessionId".into(), json!(sid));
        }

        let serialized = serde_json::to_string(&Value::Object(payload))?;
        let (tx, rx) = oneshot::channel();
        self.inner
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, tx);

        if self.inner.write_tx.send(Message::Text(serialized)).is_err() {
            self.inner
                .pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
            self.inner.closed.store(true, Ordering::Release);
            return Err(RuntimeError::Sandbox(format!(
                "failed to write CDP command '{method}': WebSocket writer closed"
            )));
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(Ok(val))) => Ok(val),
            Ok(Ok(Err(rpc_err))) => Err(RuntimeError::Sandbox(format!(
                "CDP '{method}' error: {rpc_err}"
            ))),
            Ok(Err(_)) => Err(RuntimeError::Sandbox(format!(
                "CDP '{method}' response channel dropped"
            ))),
            Err(_) => {
                self.inner
                    .pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&id);
                Err(RuntimeError::Sandbox(format!(
                    "CDP '{method}' timed out after {}ms",
                    timeout.as_millis()
                )))
            }
        }
    }

    /// Fire-and-forget CDP command for non-blocking interceptor responses (e.g. `Fetch.continueRequest`,
    /// `Fetch.failRequest`, `Page.handleJavaScriptDialog`).
    pub fn send_detached(&self, method: &str, params: Value, session_id: Option<&str>) {
        if !self.is_alive() {
            return;
        }
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let mut payload = serde_json::Map::with_capacity(4);
        payload.insert("id".into(), json!(id));
        payload.insert("method".into(), json!(method));
        payload.insert(
            "params".into(),
            if params.is_object() {
                params
            } else {
                json!({})
            },
        );
        if let Some(sid) = session_id.filter(|s| !s.is_empty()) {
            payload.insert("sessionId".into(), json!(sid));
        }
        if let Ok(serialized) = serde_json::to_string(&Value::Object(payload)) {
            let _ = self.inner.write_tx.send(Message::Text(serialized));
        }
    }

    /// Close the CDP WebSocket connection and abort background reader/writer tasks immediately.
    pub fn shutdown(&self) {
        if !self.inner.closed.swap(true, Ordering::AcqRel) {
            let _ = self.inner.write_tx.send(Message::Close(None));
        }
        let drained: PendingMap =
            std::mem::take(&mut *self.inner.pending.lock().unwrap_or_else(|e| e.into_inner()));
        for (_, tx) in drained {
            let _ = tx.send(Err("CDP client shut down".into()));
        }
        let tasks: Vec<JoinHandle<()>> =
            std::mem::take(&mut *self.inner.tasks.lock().unwrap_or_else(|e| e.into_inner()));
        for h in tasks {
            h.abort();
        }
    }
}

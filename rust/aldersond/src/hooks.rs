//! Non-blocking alert hook and webhook dispatcher for `aldersond`.
//!
//! Supported built-in sinks:
//! - `webhook`: Async HTTP/HTTPS POST dispatcher with OCSF, raw decision, Slack, or PagerDuty
//!   payloads, HMAC-SHA256 signing, custom headers, bounded retries, and per-entity cooldowns.
//! - `jsonl`: Newline-delimited JSON audit sink (`stdout`, `stderr`, or a file path) for log
//!   shippers such as Fluent Bit, Vector, or Filebeat.
//! - Custom in-process hooks via the [`AlertHook`] trait.

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use crate::engine::ScoreDecision;

const DEFAULT_QUEUE_CAPACITY: usize = 1024;
const DEFAULT_TIMEOUT_MS: u64 = 3000;
const DEFAULT_MAX_RETRIES: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum HookKind {
    #[default]
    Webhook,
    Jsonl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PayloadFormat {
    #[default]
    Ocsf,
    Decision,
    Slack,
    Pagerduty,
}

impl PayloadFormat {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ocsf" => Ok(Self::Ocsf),
            "decision" | "json" => Ok(Self::Decision),
            "slack" => Ok(Self::Slack),
            "pagerduty" | "pd" => Ok(Self::Pagerduty),
            other => Err(anyhow!(
                "unsupported hook format '{}': expected ocsf, decision, slack, or pagerduty",
                other
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ocsf => "ocsf",
            Self::Decision => "decision",
            Self::Slack => "slack",
            Self::Pagerduty => "pagerduty",
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct HookConfig {
    #[serde(default = "default_hook_name")]
    pub name: String,
    #[serde(rename = "type", default)]
    pub kind: HookKind,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub format: PayloadFormat,
    #[serde(default = "default_tiers")]
    pub tiers: Vec<String>,
    #[serde(default)]
    pub surfaces: Vec<String>,
    #[serde(default)]
    pub tenants: Vec<String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub routing_key: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_max_retries")]
    pub max_retries: usize,
    #[serde(default)]
    pub cooldown_sec: f64,
}

fn default_hook_name() -> String {
    "hook".to_string()
}
fn default_tiers() -> Vec<String> {
    vec!["auto_block".to_string(), "incident_page".to_string()]
}
fn default_timeout_ms() -> u64 {
    DEFAULT_TIMEOUT_MS
}
fn default_max_retries() -> usize {
    DEFAULT_MAX_RETRIES
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct HooksFileConfig {
    #[serde(default)]
    pub hooks: Vec<HookConfig>,
    #[serde(default)]
    pub queue_capacity: Option<usize>,
}

/// Extension trait for embedding custom in-process alert sinks.
#[allow(dead_code)]
pub trait AlertHook: Send + Sync {
    fn name(&self) -> &str;
    fn kind(&self) -> &str;
    fn matches(&self, decision: &ScoreDecision) -> bool;
    fn on_decision(&self, decision: &ScoreDecision) -> Result<()>;
}

#[derive(Default)]
pub struct HookCounters {
    pub enqueued: AtomicU64,
    pub delivered: AtomicU64,
    pub failed: AtomicU64,
    pub dropped: AtomicU64,
    pub deduped: AtomicU64,
}

impl HookCounters {
    fn snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "enqueued": self.enqueued.load(Ordering::Relaxed),
            "delivered": self.delivered.load(Ordering::Relaxed),
            "failed": self.failed.load(Ordering::Relaxed),
            "dropped": self.dropped.load(Ordering::Relaxed),
            "deduped": self.deduped.load(Ordering::Relaxed),
        })
    }
}

struct BuiltinHookSlot {
    config: HookConfig,
    tx: mpsc::Sender<ScoreDecision>,
    counters: Arc<HookCounters>,
    cooldowns: Mutex<HashMap<(String, String, String), f64>>,
}

struct CustomHookSlot {
    hook: Arc<dyn AlertHook>,
    counters: Arc<HookCounters>,
}

pub struct HookDispatcher {
    builtin: Vec<BuiltinHookSlot>,
    custom: Mutex<Vec<CustomHookSlot>>,
}

impl HookDispatcher {
    pub fn empty() -> Self {
        Self {
            builtin: Vec::new(),
            custom: Mutex::new(Vec::new()),
        }
    }

    pub fn load_file(path: &Path) -> Result<HooksFileConfig> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading hooks config {:?}", path))?;
        let parsed: HooksFileConfig = serde_json::from_str(&raw)
            .with_context(|| format!("parsing hooks config {:?}", path))?;
        Ok(parsed)
    }

    pub fn start(configs: Vec<HookConfig>, queue_capacity: Option<usize>) -> Result<Self> {
        let cap = queue_capacity.unwrap_or(DEFAULT_QUEUE_CAPACITY).max(16);
        let mut builtin = Vec::with_capacity(configs.len());

        for (idx, mut cfg) in configs.into_iter().enumerate() {
            if cfg.name.trim().is_empty() || cfg.name == "hook" {
                cfg.name = format!(
                    "{}-{}",
                    match cfg.kind {
                        HookKind::Webhook => "webhook",
                        HookKind::Jsonl => "jsonl",
                    },
                    idx + 1
                );
            }
            cfg.url = cfg.url.map(|u| expand_env_vars(&u));
            cfg.path = cfg.path.map(|p| expand_env_vars(&p));
            cfg.secret = cfg.secret.map(|s| expand_env_vars(&s));
            cfg.routing_key = cfg.routing_key.map(|k| expand_env_vars(&k));
            cfg.headers = cfg
                .headers
                .into_iter()
                .map(|(k, v)| (k, expand_env_vars(&v)))
                .collect();

            match cfg.kind {
                HookKind::Webhook => {
                    let url = cfg
                        .url
                        .as_deref()
                        .filter(|u| !u.trim().is_empty())
                        .ok_or_else(|| anyhow!("webhook hook '{}' requires a non-empty 'url'", cfg.name))?;
                    if !(url.starts_with("http://") || url.starts_with("https://")) {
                        return Err(anyhow!(
                            "webhook hook '{}' url must start with http:// or https://",
                            cfg.name
                        ));
                    }
                }
                HookKind::Jsonl => {
                    let path = cfg
                        .path
                        .as_deref()
                        .filter(|p| !p.trim().is_empty())
                        .ok_or_else(|| anyhow!("jsonl hook '{}' requires a non-empty 'path'", cfg.name))?;
                    if path != "stdout" && path != "stderr" {
                        if let Some(parent) = Path::new(path).parent() {
                            if !parent.as_os_str().is_empty() {
                                std::fs::create_dir_all(parent).with_context(|| {
                                    format!("creating parent directory for jsonl hook '{}'", cfg.name)
                                })?;
                            }
                        }
                    }
                }
            }

            let (tx, rx) = mpsc::channel::<ScoreDecision>(cap);
            let counters = Arc::new(HookCounters::default());
            let worker_cfg = cfg.clone();
            let worker_counters = Arc::clone(&counters);

            match cfg.kind {
                HookKind::Webhook => {
                    let client = reqwest::Client::builder()
                        .timeout(Duration::from_millis(cfg.timeout_ms.max(100)))
                        .user_agent("aldersond/1.0.0")
                        .build()
                        .context("building webhook HTTP client")?;
                    tokio::spawn(run_webhook_worker(worker_cfg, client, rx, worker_counters));
                }
                HookKind::Jsonl => {
                    tokio::spawn(run_jsonl_worker(worker_cfg, rx, worker_counters));
                }
            }

            builtin.push(BuiltinHookSlot {
                config: cfg,
                tx,
                counters,
                cooldowns: Mutex::new(HashMap::new()),
            });
        }

        Ok(Self {
            builtin,
            custom: Mutex::new(Vec::new()),
        })
    }

    #[allow(dead_code)]
    pub fn register_custom(&self, hook: Arc<dyn AlertHook>) {
        self.custom.lock().unwrap().push(CustomHookSlot {
            hook,
            counters: Arc::new(HookCounters::default()),
        });
    }

    #[allow(dead_code)]
    pub fn configured_count(&self) -> usize {
        self.builtin.len() + self.custom.lock().unwrap().len()
    }

    /// Non-blocking fan-out invoked from the scoring hot path.
    pub fn emit(&self, decision: &ScoreDecision) {
        self.emit_filtered(decision, None, false);
    }

    /// Dispatch a synthetic test alert through all hooks or a single named hook.
    pub fn emit_test(&self, hook_name: Option<&str>, tenant_id: &str) -> serde_json::Value {
        let now_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        let synthetic = ScoreDecision {
            tenant_id: tenant_id.to_string(),
            entity_id: "alderson-hook-test".to_string(),
            target_id: "route:/v1/hooks/test".to_string(),
            ts: now_ts,
            dt_sec: 0.0,
            surface: "http_waf".to_string(),
            tier: "auto_block".to_string(),
            event_score: 4.2,
            entity_score: 4.2,
            target_entity_score: 0.0,
            base_score: 4.2,
            syntax_hit: true,
            syntax_evidence: "hook_connectivity_test".to_string(),
            active_stages: vec![("initial_access".to_string(), 0.99)],
            latency_ms: 0.0,
            top_evidence: Vec::new(),
        };
        let dispatched = self.emit_filtered(&synthetic, hook_name, true);
        serde_json::json!({
            "status": "dispatched",
            "dispatched_hooks": dispatched,
            "tenant_id": tenant_id,
            "ts": now_ts,
        })
    }

    fn emit_filtered(
        &self,
        decision: &ScoreDecision,
        only_hook: Option<&str>,
        bypass_filters: bool,
    ) -> usize {
        let mut dispatched = 0usize;

        for slot in &self.builtin {
            if let Some(target_name) = only_hook {
                if slot.config.name != target_name {
                    continue;
                }
            }
            if !bypass_filters && !matches_filters(&slot.config, decision) {
                continue;
            }
            if !bypass_filters && slot.config.cooldown_sec > 0.0 {
                let key = (
                    decision.tenant_id.clone(),
                    decision.entity_id.clone(),
                    decision.tier.clone(),
                );
                let mut cd = slot.cooldowns.lock().unwrap();
                if let Some(&last_ts) = cd.get(&key) {
                    if (decision.ts - last_ts) < slot.config.cooldown_sec {
                        slot.counters.deduped.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                }
                if cd.len() >= 10_000 {
                    cd.clear();
                }
                cd.insert(key, decision.ts);
            }
            match slot.tx.try_send(decision.clone()) {
                Ok(()) => {
                    slot.counters.enqueued.fetch_add(1, Ordering::Relaxed);
                    dispatched += 1;
                }
                Err(_) => {
                    slot.counters.dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        let custom_slots = self.custom.lock().unwrap();
        for slot in custom_slots.iter() {
            if let Some(target_name) = only_hook {
                if slot.hook.name() != target_name {
                    continue;
                }
            }
            if !bypass_filters && !slot.hook.matches(decision) {
                continue;
            }
            slot.counters.enqueued.fetch_add(1, Ordering::Relaxed);
            match slot.hook.on_decision(decision) {
                Ok(()) => {
                    slot.counters.delivered.fetch_add(1, Ordering::Relaxed);
                    dispatched += 1;
                }
                Err(_) => {
                    slot.counters.failed.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        dispatched
    }

    pub fn summary_counts(&self) -> (usize, u64, u64, u64, u64) {
        let mut delivered = 0u64;
        let mut failed = 0u64;
        let mut dropped = 0u64;
        let mut deduped = 0u64;
        for slot in &self.builtin {
            delivered += slot.counters.delivered.load(Ordering::Relaxed);
            failed += slot.counters.failed.load(Ordering::Relaxed);
            dropped += slot.counters.dropped.load(Ordering::Relaxed);
            deduped += slot.counters.deduped.load(Ordering::Relaxed);
        }
        let custom_slots = self.custom.lock().unwrap();
        for slot in custom_slots.iter() {
            delivered += slot.counters.delivered.load(Ordering::Relaxed);
            failed += slot.counters.failed.load(Ordering::Relaxed);
            dropped += slot.counters.dropped.load(Ordering::Relaxed);
            deduped += slot.counters.deduped.load(Ordering::Relaxed);
        }
        (self.builtin.len() + custom_slots.len(), delivered, failed, dropped, deduped)
    }

    pub fn status_json(&self) -> serde_json::Value {
        let mut hooks = Vec::new();
        for slot in &self.builtin {
            let mut safe_headers = HashMap::new();
            for k in slot.config.headers.keys() {
                let lower = k.to_ascii_lowercase();
                if lower.contains("auth") || lower.contains("token") || lower.contains("key") || lower.contains("secret") {
                    safe_headers.insert(k.clone(), "***".to_string());
                } else if let Some(v) = slot.config.headers.get(k) {
                    safe_headers.insert(k.clone(), v.clone());
                }
            }
            hooks.push(serde_json::json!({
                "name": slot.config.name,
                "type": slot.config.kind,
                "target": slot.config.url.as_deref().or(slot.config.path.as_deref()).unwrap_or(""),
                "format": slot.config.format.as_str(),
                "tiers": slot.config.tiers,
                "surfaces": slot.config.surfaces,
                "tenants": slot.config.tenants,
                "signed": slot.config.secret.as_deref().map(|s| !s.is_empty()).unwrap_or(false),
                "headers": safe_headers,
                "timeout_ms": slot.config.timeout_ms,
                "max_retries": slot.config.max_retries,
                "cooldown_sec": slot.config.cooldown_sec,
                "stats": slot.counters.snapshot(),
            }));
        }
        {
            let custom_slots = self.custom.lock().unwrap();
            for slot in custom_slots.iter() {
                hooks.push(serde_json::json!({
                    "name": slot.hook.name(),
                    "type": slot.hook.kind(),
                    "stats": slot.counters.snapshot(),
                }));
            }
        }
        let (configured, delivered, failed, dropped, deduped) = self.summary_counts();
        serde_json::json!({
            "configured": configured,
            "totals": {
                "delivered": delivered,
                "failed": failed,
                "dropped": dropped,
                "deduped": deduped,
            },
            "hooks": hooks,
        })
    }

    pub fn prometheus_lines(&self) -> String {
        let (configured, _, _, _, _) = self.summary_counts();
        let mut out = format!(
            "# HELP alderson_hooks_configured Configured alert hooks\n\
             # TYPE alderson_hooks_configured gauge\n\
             alderson_hooks_configured {}\n\
             # HELP alderson_hook_deliveries_total Hook delivery outcomes\n\
             # TYPE alderson_hook_deliveries_total counter\n",
            configured
        );
        for slot in &self.builtin {
            let name = escape_prom_label(&slot.config.name);
            out.push_str(&format!(
                "alderson_hook_deliveries_total{{hook=\"{}\",status=\"delivered\"}} {}\n\
                 alderson_hook_deliveries_total{{hook=\"{}\",status=\"failed\"}} {}\n\
                 alderson_hook_deliveries_total{{hook=\"{}\",status=\"dropped\"}} {}\n\
                 alderson_hook_deliveries_total{{hook=\"{}\",status=\"deduped\"}} {}\n",
                name,
                slot.counters.delivered.load(Ordering::Relaxed),
                name,
                slot.counters.failed.load(Ordering::Relaxed),
                name,
                slot.counters.dropped.load(Ordering::Relaxed),
                name,
                slot.counters.deduped.load(Ordering::Relaxed),
            ));
        }
        let custom_slots = self.custom.lock().unwrap();
        for slot in custom_slots.iter() {
            let name = escape_prom_label(slot.hook.name());
            out.push_str(&format!(
                "alderson_hook_deliveries_total{{hook=\"{}\",status=\"delivered\"}} {}\n\
                 alderson_hook_deliveries_total{{hook=\"{}\",status=\"failed\"}} {}\n",
                name,
                slot.counters.delivered.load(Ordering::Relaxed),
                name,
                slot.counters.failed.load(Ordering::Relaxed),
            ));
        }
        out
    }
}

pub fn matches_filters(cfg: &HookConfig, decision: &ScoreDecision) -> bool {
    if !cfg.tiers.is_empty() && !cfg.tiers.iter().any(|t| t == "*" || t == &decision.tier) {
        return false;
    }
    if !cfg.surfaces.is_empty() && !cfg.surfaces.iter().any(|s| s == "*" || s == &decision.surface) {
        return false;
    }
    if !cfg.tenants.is_empty() && !cfg.tenants.iter().any(|t| t == "*" || t == &decision.tenant_id) {
        return false;
    }
    true
}

pub fn format_payload(
    decision: &ScoreDecision,
    format: PayloadFormat,
    routing_key: Option<&str>,
) -> serde_json::Value {
    match format {
        PayloadFormat::Ocsf => decision.to_ocsf_finding(),
        PayloadFormat::Decision => serde_json::to_value(decision).unwrap_or_else(|_| serde_json::json!({})),
        PayloadFormat::Slack => {
            let evidence = if decision.syntax_evidence.is_empty() {
                "none"
            } else {
                decision.syntax_evidence.as_str()
            };
            serde_json::json!({
                "text": format!(
                    "[Alderson] {} on {} (entity={}, tenant={})",
                    decision.tier, decision.surface, decision.entity_id, decision.tenant_id
                ),
                "blocks": [
                    {
                        "type": "header",
                        "text": {
                            "type": "plain_text",
                            "text": format!("Alderson Alert: {}", decision.tier)
                        }
                    },
                    {
                        "type": "section",
                        "fields": [
                            {"type": "mrkdwn", "text": format!("*Tenant:*\n{}", decision.tenant_id)},
                            {"type": "mrkdwn", "text": format!("*Entity:*\n{}", decision.entity_id)},
                            {"type": "mrkdwn", "text": format!("*Surface:*\n{}", decision.surface)},
                            {"type": "mrkdwn", "text": format!("*Target:*\n{}", decision.target_id)},
                            {"type": "mrkdwn", "text": format!("*Score:*\n{:.3} ({:.2} ms)", decision.entity_score, decision.latency_ms)},
                            {"type": "mrkdwn", "text": format!("*Evidence:*\n{}", evidence)}
                        ]
                    }
                ]
            })
        }
        PayloadFormat::Pagerduty => {
            let pd_sev = match decision.tier.as_str() {
                "auto_block" => "critical",
                "incident_page" => "error",
                "verify" => "warning",
                _ => "info",
            };
            let mut body = serde_json::json!({
                "event_action": "trigger",
                "dedup_key": format!("alderson:{}:{}:{}", decision.tenant_id, decision.entity_id, decision.surface),
                "payload": {
                    "summary": format!("Alderson {} on {} ({})", decision.tier, decision.surface, decision.entity_id),
                    "source": decision.target_id,
                    "severity": pd_sev,
                    "component": decision.surface,
                    "group": decision.tenant_id,
                    "custom_details": decision.to_ocsf_finding(),
                }
            });
            if let Some(rk) = routing_key {
                if !rk.is_empty() {
                    body["routing_key"] = serde_json::Value::String(rk.to_string());
                }
            }
            body
        }
    }
}

/// RFC 2104 HMAC-SHA256 hex digest using `sha2::Sha256`.
pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        key_block[..hashed.len()].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

/// Expand `${ENV_VAR}` placeholders in hook config values.
pub fn expand_env_vars(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find('}') {
            let var_name = &after[..end];
            if let Ok(val) = std::env::var(var_name) {
                out.push_str(&val);
            } else {
                out.push_str(&rest[start..start + 2 + end + 1]);
            }
            rest = &after[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

fn escape_prom_label(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

async fn run_webhook_worker(
    cfg: HookConfig,
    client: reqwest::Client,
    mut rx: mpsc::Receiver<ScoreDecision>,
    counters: Arc<HookCounters>,
) {
    let url = cfg.url.clone().unwrap_or_default();
    while let Some(decision) = rx.recv().await {
        let payload = format_payload(&decision, cfg.format, cfg.routing_key.as_deref());
        let body_bytes = match serde_json::to_vec(&payload) {
            Ok(b) => b,
            Err(_) => {
                counters.failed.fetch_add(1, Ordering::Relaxed);
                continue;
            }
        };

        let ts_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let ts_str = ts_sec.to_string();

        let sig_header = cfg.secret.as_deref().filter(|s| !s.is_empty()).map(|secret| {
            let mut signed_msg = Vec::with_capacity(ts_str.len() + 1 + body_bytes.len());
            signed_msg.extend_from_slice(ts_str.as_bytes());
            signed_msg.push(b'.');
            signed_msg.extend_from_slice(&body_bytes);
            format!("sha256={}", hmac_sha256_hex(secret.as_bytes(), &signed_msg))
        });

        let mut ok = false;
        let attempts = cfg.max_retries + 1;
        for attempt in 0..attempts {
            let mut req = client
                .post(&url)
                .header("Content-Type", "application/json")
                .header("X-Alderson-Event", "alert")
                .header("X-Alderson-Tier", &decision.tier)
                .header("X-Alderson-Timestamp", &ts_str)
                .body(body_bytes.clone());

            if let Some(ref sig) = sig_header {
                req = req.header("X-Alderson-Signature-256", sig);
            }
            for (k, v) in &cfg.headers {
                req = req.header(k, v);
            }

            let retryable = match req.send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        ok = true;
                        false
                    } else {
                        status.as_u16() == 429 || status.is_server_error()
                    }
                }
                Err(_) => true,
            };

            if ok || !retryable || attempt + 1 >= attempts {
                break;
            }
            let backoff_ms = 150u64.saturating_mul(1u64 << attempt.min(4));
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        }

        if ok {
            counters.delivered.fetch_add(1, Ordering::Relaxed);
        } else {
            counters.failed.fetch_add(1, Ordering::Relaxed);
        }
    }
}

async fn run_jsonl_worker(
    cfg: HookConfig,
    mut rx: mpsc::Receiver<ScoreDecision>,
    counters: Arc<HookCounters>,
) {
    let target = cfg.path.clone().unwrap_or_default();
    while let Some(decision) = rx.recv().await {
        let payload = format_payload(&decision, cfg.format, cfg.routing_key.as_deref());
        let line = match serde_json::to_string(&payload) {
            Ok(s) => s,
            Err(_) => {
                counters.failed.fetch_add(1, Ordering::Relaxed);
                continue;
            }
        };

        let target_clone = target.clone();
        let write_res = tokio::task::spawn_blocking(move || -> Result<()> {
            match target_clone.as_str() {
                "stdout" => {
                    let mut out = std::io::stdout().lock();
                    writeln!(out, "{}", line)?;
                }
                "stderr" => {
                    let mut err = std::io::stderr().lock();
                    writeln!(err, "{}", line)?;
                }
                path => {
                    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
                    writeln!(file, "{}", line)?;
                }
            }
            Ok(())
        })
        .await;

        match write_res {
            Ok(Ok(())) => {
                counters.delivered.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                counters.failed.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Bytes;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use axum::Router;

    fn sample_decision(tier: &str, surface: &str, tenant: &str, ts: f64) -> ScoreDecision {
        ScoreDecision {
            tenant_id: tenant.to_string(),
            entity_id: "203.0.113.99".to_string(),
            target_id: "route:/search".to_string(),
            ts,
            dt_sec: 1.0,
            surface: surface.to_string(),
            tier: tier.to_string(),
            event_score: 3.8,
            entity_score: 4.1,
            target_entity_score: 0.2,
            base_score: 3.5,
            syntax_hit: true,
            syntax_evidence: "sqli:union_select".to_string(),
            active_stages: vec![("initial_access".to_string(), 0.91)],
            latency_ms: 1.5,
            top_evidence: Vec::new(),
        }
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_vectors() {
        // RFC 4231 Test Case 1
        let key1 = [0x0bu8; 20];
        assert_eq!(
            hmac_sha256_hex(&key1, b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // RFC 4231 Test Case 2
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn filter_and_format_payloads() {
        let dec = sample_decision("auto_block", "http_waf", "acme", 100.0);
        let cfg = HookConfig {
            name: "slack-waf".to_string(),
            kind: HookKind::Webhook,
            url: Some("http://127.0.0.1:9999/hook".to_string()),
            path: None,
            format: PayloadFormat::Slack,
            tiers: vec!["auto_block".to_string()],
            surfaces: vec!["http_waf".to_string()],
            tenants: vec!["acme".to_string()],
            headers: HashMap::new(),
            secret: None,
            routing_key: None,
            timeout_ms: 1000,
            max_retries: 1,
            cooldown_sec: 0.0,
        };
        assert!(matches_filters(&cfg, &dec));
        assert!(!matches_filters(&cfg, &sample_decision("allow", "http_waf", "acme", 100.0)));
        assert!(!matches_filters(&cfg, &sample_decision("auto_block", "cloud_iam", "acme", 100.0)));
        assert!(!matches_filters(&cfg, &sample_decision("auto_block", "http_waf", "other", 100.0)));

        let slack = format_payload(&dec, PayloadFormat::Slack, None);
        assert!(slack["text"].as_str().unwrap().contains("auto_block"));
        assert!(slack["blocks"].as_array().unwrap().len() >= 2);

        let pd = format_payload(&dec, PayloadFormat::Pagerduty, Some("rk-123"));
        assert_eq!(pd["routing_key"], "rk-123");
        assert_eq!(pd["event_action"], "trigger");
        assert_eq!(pd["payload"]["severity"], "critical");
    }

    #[tokio::test]
    async fn webhook_delivers_signed_ocsf_with_retry_and_cooldown() {
        struct ReceivedHook {
            sig: String,
            ts: String,
            custom: String,
            body: Vec<u8>,
        }

        #[derive(Default)]
        struct ReceiverState {
            attempts: AtomicU64,
            received: Mutex<Vec<ReceivedHook>>,
        }

        let state = Arc::new(ReceiverState::default());
        let app = Router::new()
            .route(
                "/alert",
                post(
                    |State(st): State<Arc<ReceiverState>>, headers: HeaderMap, body: Bytes| async move {
                        let n = st.attempts.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            return StatusCode::INTERNAL_SERVER_ERROR;
                        }
                        let sig = headers
                            .get("x-alderson-signature-256")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let ts = headers
                            .get("x-alderson-timestamp")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let custom = headers
                            .get("x-custom-source")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        st.received
                            .lock()
                            .unwrap()
                            .push(ReceivedHook {
                                sig,
                                ts,
                                custom,
                                body: body.to_vec(),
                            });
                        StatusCode::OK
                    },
                ),
            )
            .with_state(Arc::clone(&state));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let secret = "super-secret-signing-key";
        let mut headers = HashMap::new();
        headers.insert("X-Custom-Source".to_string(), "alderson-ci".to_string());

        let jsonl_path = std::env::temp_dir().join(format!(
            "alderson-hooks-test-{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&jsonl_path);

        let dispatcher = HookDispatcher::start(
            vec![
                HookConfig {
                    name: "siem-webhook".to_string(),
                    kind: HookKind::Webhook,
                    url: Some(format!("http://{}/alert", addr)),
                    path: None,
                    format: PayloadFormat::Ocsf,
                    tiers: vec!["auto_block".to_string(), "incident_page".to_string()],
                    surfaces: Vec::new(),
                    tenants: Vec::new(),
                    headers,
                    secret: Some(secret.to_string()),
                    routing_key: None,
                    timeout_ms: 2000,
                    max_retries: 2,
                    cooldown_sec: 30.0,
                },
                HookConfig {
                    name: "audit-jsonl".to_string(),
                    kind: HookKind::Jsonl,
                    url: None,
                    path: Some(jsonl_path.to_string_lossy().to_string()),
                    format: PayloadFormat::Ocsf,
                    tiers: vec!["auto_block".to_string()],
                    surfaces: Vec::new(),
                    tenants: Vec::new(),
                    headers: HashMap::new(),
                    secret: None,
                    routing_key: None,
                    timeout_ms: 1000,
                    max_retries: 0,
                    cooldown_sec: 0.0,
                },
            ],
            Some(64),
        )
        .unwrap();

        // Allow event should be ignored by both hooks
        dispatcher.emit(&sample_decision("allow", "http_waf", "acme", 1000.0));
        // First auto_block should be delivered (after 1 retry on 500)
        dispatcher.emit(&sample_decision("auto_block", "http_waf", "acme", 1001.0));
        // Second auto_block within 30s cooldown should be deduped on webhook, delivered on jsonl
        dispatcher.emit(&sample_decision("auto_block", "http_waf", "acme", 1005.0));

        // Wait up to 3s for async delivery
        for _ in 0..60 {
            let (_, delivered, _, _, deduped) = dispatcher.summary_counts();
            if delivered >= 3 && deduped >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let (_, delivered, failed, dropped, deduped) = dispatcher.summary_counts();
        assert_eq!(failed, 0);
        assert_eq!(dropped, 0);
        assert_eq!(deduped, 1);
        assert_eq!(delivered, 3); // 1 webhook + 2 jsonl

        let received = state.received.lock().unwrap();
        assert_eq!(received.len(), 1);
        let item = &received[0];
        assert_eq!(item.custom, "alderson-ci");
        let mut msg = Vec::new();
        msg.extend_from_slice(item.ts.as_bytes());
        msg.push(b'.');
        msg.extend_from_slice(&item.body);
        assert_eq!(item.sig, format!("sha256={}", hmac_sha256_hex(secret.as_bytes(), &msg)));

        let parsed: serde_json::Value = serde_json::from_slice(&item.body).unwrap();
        assert_eq!(parsed["class_uid"], 2004);
        assert_eq!(parsed["action"], "auto_block");

        // Regression test: status_json() and prometheus_lines() must never self-deadlock
        let empty_status = HookDispatcher::empty().status_json();
        assert_eq!(empty_status["configured"], 0);
        let status = dispatcher.status_json();
        assert_eq!(status["configured"], 2);
        assert_eq!(status["totals"]["delivered"], 3);
        assert_eq!(status["totals"]["deduped"], 1);
        let prom = dispatcher.prometheus_lines();
        assert!(prom.contains("alderson_hooks_configured 2"));
        assert!(prom.contains("alderson_hook_deliveries_total{hook=\"siem-webhook\",status=\"delivered\"} 1"));

        let jsonl_lines = std::fs::read_to_string(&jsonl_path).unwrap();
        assert_eq!(jsonl_lines.lines().count(), 2);
        let _ = std::fs::remove_file(&jsonl_path);

        server_task.abort();
    }
}

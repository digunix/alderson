//! Alderson native Rust inference engine:
//! - Dual-graph ONNX Runtime (`encoder.onnx` / `encoder_int8.onnx` + `state_step.onnx`)
//! - Fixed-bucket tokenization (`L in {64, 128, 256}`) via Hugging Face Rust `tokenizers`
//! - Fixed `2.0 KB` `half::f16` (`[4, 256]`) bounded LRU Actor & Target states per `tenant_id`
//! - PII/secret redaction, deterministic inline HTTP syntax checks, O(1) entity context features
//! - Root-cause evidence buffer, OCSF v1.x `class_uid=2004`, and Prometheus `/metrics`

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use half::f16;
use ort::session::builder::GraphOptimizationLevel;
use ort::session::Session;
use ort::value::Tensor;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokenizers::Tokenizer;

use crate::hooks::HookDispatcher;
use crate::sql_guard::{truncate_utf8, url_decode_twice, SqlGuard};

pub const CONTEXT_FEATURE_DIM: usize = 40;
pub const NUM_STAGES: usize = 8;
pub const STAGE_NAMES: [&str; NUM_STAGES] = [
    "recon",
    "initial_access",
    "execution",
    "persistence",
    "priv_esc",
    "credential_access",
    "lateral_movement",
    "exfiltration",
];

#[derive(Debug, Clone, Deserialize)]
pub struct ModelManifest {
    pub schema_version: String,
    #[serde(default = "default_version")]
    pub version: String,
    pub embed_dim: usize,
    pub ctx_dim: usize,
    pub num_heads: usize,
    pub head_state_dim: usize,
    pub state_bytes_fp16: usize,
    pub max_length: usize,
    pub fixed_buckets: Vec<usize>,
    pub default_threshold: f32,
    #[allow(dead_code)]
    pub inline_threshold: f32,
    pub default_encoder: String,
    pub int8_encoder: String,
    pub state_step: String,
    pub tokenizer: String,
    #[serde(default)]
    pub sha256: HashMap<String, String>,
}

fn default_version() -> String {
    "1.0.0".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub struct ScoreEventRequest {
    #[serde(alias = "text", alias = "log")]
    pub raw: String,
    #[serde(default = "default_anon")]
    pub entity_id: String,
    #[serde(default = "default_tenant")]
    pub tenant_id: String,
    #[serde(default = "default_auto")]
    pub surface: String,
    pub target_id: Option<String>,
    pub ts: Option<f64>,
    pub http_status: Option<u16>,
    #[serde(default = "default_unknown")]
    pub entity_role: String,
    #[serde(default = "default_crit")]
    pub asset_criticality: f32,
    #[serde(default)]
    pub route_expected_prose: bool,
    #[serde(default)]
    pub format: Option<String>,
}

fn default_anon() -> String {
    "anon".to_string()
}
fn default_tenant() -> String {
    "default".to_string()
}
fn default_auto() -> String {
    "auto".to_string()
}
fn default_unknown() -> String {
    "unknown".to_string()
}
fn default_crit() -> f32 {
    0.5
}

#[derive(Debug, Clone, Serialize)]
pub struct EvidenceItem {
    pub ts: f64,
    pub surface: String,
    pub event_score: f32,
    pub entity_score: f32,
    pub delta_score: f32,
    pub top_stage: String,
    pub syntax_evidence: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScoreDecision {
    pub tenant_id: String,
    pub entity_id: String,
    pub target_id: String,
    pub ts: f64,
    pub dt_sec: f32,
    pub surface: String,
    pub tier: String,
    pub event_score: f32,
    pub entity_score: f32,
    pub target_entity_score: f32,
    pub base_score: f32,
    pub syntax_hit: bool,
    pub syntax_evidence: String,
    pub active_stages: Vec<(String, f32)>,
    pub latency_ms: f64,
    pub top_evidence: Vec<EvidenceItem>,
}

impl ScoreDecision {
    pub fn to_ocsf_finding(&self) -> serde_json::Value {
        let (sev_id, sev_name) = match self.tier.as_str() {
            "auto_block" => (5, "Critical"),
            "incident_page" => (4, "High"),
            "verify" => (3, "Medium"),
            "watch" => (2, "Low"),
            _ => (1, "Informational"),
        };
        let act_id = match self.tier.as_str() {
            "auto_block" => 2,
            "allow" | "allowlisted" => 1,
            _ => 99,
        };
        serde_json::json!({
            "class_uid": 2004,
            "class_name": "Detection Finding",
            "category_uid": 2,
            "category_name": "Findings",
            "activity_id": 1,
            "type_uid": 200401,
            "time": (self.ts * 1000.0) as i64,
            "severity_id": sev_id,
            "severity": sev_name,
            "action_id": act_id,
            "action": self.tier,
            "metadata": {
                "version": "1.3.0",
                "product": {"name": "Alderson", "vendor_name": "alderson", "version": "1.0.0"},
                "tenant_uid": self.tenant_id,
            },
            "finding_info": {
                "uid": format!("{}:{}:{}", self.tenant_id, self.entity_id, (self.ts * 1000.0) as i64),
                "title": format!("Alderson {} on {} ({})", self.tier, self.surface, self.entity_id),
                "analytic": {"name": "Alderson", "type": "Inline Streaming Sensor"},
            },
            "actor": {"user": {"uid": self.entity_id}},
            "resources": [{"uid": self.target_id, "type": self.surface}],
            "evidences": self.top_evidence,
            "unmapped": {
                "entity_score": self.entity_score,
                "event_score": self.event_score,
                "base_score": self.base_score,
                "syntax_hit": self.syntax_hit,
                "syntax_evidence": self.syntax_evidence,
                "latency_ms": self.latency_ms,
            }
        })
    }
}

struct CompiledDetectors {
    jwt_re: Regex,
    secret_re: Regex,
    ssn_re: Regex,
    sql_guard: SqlGuard,
    xss_re: Regex,
    cmdi_re: Regex,
    lfi_re: Regex,
    ssti_re: Regex,
    ssrf_re: Regex,
    priv_re: Regex,
    cloud_tamper_re: Regex,
    egress_re: Regex,
    denied_re: Regex,
    auto_role_re: Regex,
    op_re: Regex,
    path_re: Regex,
    pod_re: Regex,
    host_re: Regex,
    res_re: Regex,
}

impl CompiledDetectors {
    fn new() -> Self {
        Self {
            jwt_re: Regex::new(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}").unwrap(),
            secret_re: Regex::new(r"(?i)\b(bearer\s+[A-Za-z0-9\-._~+/]{16,}=*|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|sk-[A-Za-z0-9]{20,})").unwrap(),
            ssn_re: Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").unwrap(),
            sql_guard: SqlGuard::new(),
            xss_re: Regex::new(r"(?i)(?:<script\b|javascript:|on(?:error|load|mouseover|focus)\s*=|<iframe\b|<svg\b[^>]*onload)").unwrap(),
            cmdi_re: Regex::new(r"(?i)(?:(?:;|&&|\|\||\||`|\$\()\s*(?:/bin/|/usr/bin/)?(?:cat|id|whoami|uname|curl|wget|nc|ncat|netcat|bash|sh|zsh|python|python3|perl|ruby|php)\b(?:\s|$|;|&|\||\)|`)|/bin/(?:ba)?sh\b)").unwrap(),
            lfi_re: Regex::new(r"(?i)(?:\.\./\.\./|/etc/passwd|/etc/shadow|win\.ini|php://filter|(?:/|^)(?:\.env(?:\.[a-z0-9_-]+)?|\.git/(?:config|HEAD)|\.aws/credentials|\.htpasswd|\.ssh/(?:id_rsa|authorized_keys)|wp-config\.php(?:\.bak)?)\b)").unwrap(),
            ssti_re: Regex::new(r"(?i)(?:\$\{jndi:(?:ldap|rmi|dns)://|\{\{\s*\d+\s*[\*\+]\s*\d+\s*\}\}|<!ENTITY\s+\w+\s+SYSTEM)").unwrap(),
            ssrf_re: Regex::new(r"(?i)(?:169\.254\.169\.254|metadata\.google\.internal|file:///etc/)").unwrap(),
            priv_re: Regex::new(r"(?i)(?:secretsmanager:|kms:(?:Decrypt|ScheduleKeyDeletion|DisableKey)|sts:AssumeRole|iam:(?:Create|Attach|Put|Add|Update|PassRole)|cloudtrail:(?:DeleteTrail|StopLogging|UpdateTrail|PutEventSelectors)|guardduty:(?:DeleteDetector|DisassociateFromMasterAccount|UpdateDetector)|config:(?:StopConfigurationRecorder|DeleteConfigurationRecorder)|keyvault|SecretGet|exec_shell|sudo\b|/etc/shadow|mimikatz|export_db)").unwrap(),
            cloud_tamper_re: Regex::new(r"(?i)\bop=(?:cloudtrail:(?:DeleteTrail|StopLogging)|guardduty:(?:DeleteDetector|DisassociateFromMasterAccount)|config:(?:StopConfigurationRecorder|DeleteConfigurationRecorder))\b").unwrap(),
            egress_re: Regex::new(r"(?i)(?:webhook|pastebin|oast\.|interact\.sh|ngrok|burpcollaborator|discord\.com/api/webhooks|transfer\.sh|169\.254\.169\.254)").unwrap(),
            denied_re: Regex::new(r"(?i)(?:err=(?:AccessDenied|Unauthorized|Forbidden)|status=Failure|code=403|code=401)").unwrap(),
            auto_role_re: Regex::new(r"(?i)(?:ir_automation|responder|backup_verified|datadog|prometheus|healthcheck)").unwrap(),
            op_re: Regex::new(r"\bop=([^\s|]+)").unwrap(),
            path_re: Regex::new(r"\bpath=([^\s|?]+)").unwrap(),
            pod_re: Regex::new(r"\bpod=([^\s|]+)").unwrap(),
            host_re: Regex::new(r"\bhost=([^\s|]+)").unwrap(),
            res_re: Regex::new(r"\b(?:target|res|resource|vault|role)=([^\s|]+)").unwrap(),
        }
    }

    fn scrub_pii(&self, text: &str) -> String {
        let s1 = self.jwt_re.replace_all(text, "REDACTED_JWT");
        let s2 = self.secret_re.replace_all(&s1, "REDACTED_SECRET");
        let s3 = self.ssn_re.replace_all(&s2, "REDACTED_SSN");
        s3.into_owned()
    }

    fn canonicalize(&self, raw: &str) -> String {
        let scrubbed = self.scrub_pii(raw.trim());
        if scrubbed.starts_with('{') && scrubbed.ends_with('}') {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&scrubbed) {
                if let Some(c) = canonicalize_json_value(&val) {
                    if !c.is_empty() {
                        return c;
                    }
                }
            }
        }
        if let Some(first_line) = scrubbed.lines().next() {
            let parts: Vec<&str> = first_line.split_whitespace().collect();
            if parts.len() >= 3
                && matches!(parts[0], "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS")
                && parts.last().map(|s| s.starts_with("HTTP/")).unwrap_or(false)
            {
                let mut uri = parts[1..parts.len() - 1].join(" ");
                let uri_low = uri.to_ascii_lowercase();
                if uri_low.starts_with("http://") || uri_low.starts_with("https://") {
                    if let Some((_, after)) = uri.split_once("://") {
                        uri = match after.split_once('/') {
                            Some((_, rest)) => format!("/{}", rest),
                            None => "/".to_string(),
                        };
                    }
                }
                let (path, query) = match uri.split_once('?') {
                    Some((p, q)) => (p, Some(q)),
                    None => (uri.as_str(), None),
                };
                let mut hdrs: Vec<String> = Vec::new();
                let mut body_lines: Vec<&str> = Vec::new();
                let mut in_body = false;
                for ln in scrubbed.lines().skip(1) {
                    if !in_body {
                        if ln.trim().is_empty() {
                            in_body = true;
                            continue;
                        }
                        if let Some((hn, hv_raw)) = ln.split_once(':') {
                            if let Some(formatted) = filter_http_header(hn.trim(), hv_raw.trim()) {
                                hdrs.push(formatted);
                            }
                        } else {
                            in_body = true;
                            body_lines.push(ln.trim());
                        }
                    } else if !ln.trim().is_empty() {
                        body_lines.push(ln.trim());
                    }
                }
                let mut out = format!("method={} path={}", parts[0], path);
                if let Some(q) = query {
                    if !q.is_empty() {
                        out.push_str(&format!(" query={}", q));
                    }
                }
                if !body_lines.is_empty() {
                    out.push_str(&format!(" body={}", body_lines.join(" ")));
                }
                if !hdrs.is_empty() {
                    hdrs.truncate(8);
                    out.push_str(&format!(" hdr={}", hdrs.join(" ; ")));
                }
                return out;
            }
        }
        scrubbed
    }

    fn detect_surface(&self, canon: &str, hint: &str) -> String {
        if matches!(hint, "http_waf" | "cloud_iam" | "host_ebpf" | "mcp_agent") {
            return hint.to_string();
        }
        if canon.starts_with("op=mcp:") || canon.contains(" op=mcp:") {
            return "mcp_agent".to_string();
        }
        if canon.starts_with("method=") || canon.contains(" method=") {
            return "http_waf".to_string();
        }
        if canon.contains("op=ebpf_")
            || canon.contains("op=process_")
            || canon.contains("op=file_")
            || canon.contains("op=registry_")
            || canon.contains("op=dns_query")
            || canon.contains("bin=")
            || canon.contains("cmd=")
        {
            return "host_ebpf".to_string();
        }
        "cloud_iam".to_string()
    }

    fn extract_target(&self, canon: &str, surface: &str, explicit: Option<&str>) -> String {
        if let Some(t) = explicit {
            if !t.trim().is_empty() {
                return t.trim().to_string();
            }
        }
        if surface == "http_waf" {
            if let Some(c) = self.path_re.captures(canon) {
                return format!("route:{}", truncate_utf8(&c[1], 80));
            }
            return "route:/".to_string();
        }
        if surface == "host_ebpf" {
            if let Some(c) = self.pod_re.captures(canon) {
                return format!("pod:{}", truncate_utf8(&c[1], 80));
            }
            if let Some(c) = self.host_re.captures(canon) {
                return format!("host:{}", truncate_utf8(&c[1], 80));
            }
        }
        if let Some(c) = self.res_re.captures(canon) {
            return format!("res:{}", truncate_utf8(&c[1], 80));
        }
        if let Some(c) = self.op_re.captures(canon) {
            let svc = c[1].split(':').next().unwrap_or(&c[1]);
            return format!("svc:{}", svc);
        }
        format!("surface:{}", surface)
    }

    fn check_syntax(
        &self,
        raw: &str,
        canon: &str,
        surface: &str,
        route_expected_prose: bool,
    ) -> ([f32; 8], bool, String, bool) {
        let mut flags = [0.0f32; 8];
        let decoded = url_decode_twice(canon);
        let mut non_sql_hits: Vec<&str> = Vec::new();
        if surface == "http_waf" || surface == "mcp_agent" {
            if self.xss_re.is_match(&decoded) {
                flags[1] = 1.0;
                non_sql_hits.push("xss:tag_or_handler");
            }
            if self.cmdi_re.is_match(&decoded) {
                flags[2] = 1.0;
                non_sql_hits.push("cmdi:shell_meta");
            }
            if self.lfi_re.is_match(&decoded) {
                flags[3] = 1.0;
                non_sql_hits.push("lfi:path_traversal");
            }
            if self.ssti_re.is_match(&decoded) {
                flags[4] = 1.0;
                non_sql_hits.push("ssti:template_or_jndi");
            }
            if self.ssrf_re.is_match(&decoded) {
                flags[5] = 1.0;
                non_sql_hits.push("ssrf:imds_or_file");
            }
        }
        let non_sql_hit = !non_sql_hits.is_empty();
        let sql_in_prose = self.sql_guard.is_sql_in_prose_context(
            raw,
            canon,
            non_sql_hit,
            route_expected_prose,
        );

        let mut hits: Vec<&str> = Vec::new();
        if (surface == "http_waf" || surface == "mcp_agent") && !sql_in_prose {
            if let Some(sqli_tag) = self.sql_guard.check_sqli_syntax(&decoded) {
                flags[0] = 1.0;
                hits.push(sqli_tag);
            }
        }
        hits.extend(non_sql_hits);
        let is_hit = !hits.is_empty();
        (flags, is_hit, hits.join(","), sql_in_prose)
    }
}

struct EntitySlot {
    state_fp16: Vec<f16>,
    first_ts: f64,
    last_ts: f64,
    last_was_err: bool,
    last_op: String,
    ewma_rate_1m: f32,
    high_hits: u32,
    last_ent_score: f32,
    win_events: VecDeque<(f64, String, String, bool, bool)>,
    evidence: Vec<EvidenceItem>,
}

impl EntitySlot {
    fn new(state_elems: usize, ts: f64) -> Self {
        Self {
            state_fp16: vec![f16::ZERO; state_elems],
            first_ts: ts,
            last_ts: ts,
            last_was_err: false,
            last_op: String::new(),
            ewma_rate_1m: 0.0,
            high_hits: 0,
            last_ent_score: -3.0,
            win_events: VecDeque::with_capacity(64),
            evidence: Vec::with_capacity(5),
        }
    }

    fn state_f32(&self) -> Vec<f32> {
        self.state_fp16.iter().map(|v| v.to_f32()).collect()
    }

    fn set_state_f32(&mut self, data: &[f32]) {
        for (dst, &src) in self.state_fp16.iter_mut().zip(data.iter()) {
            *dst = f16::from_f32(src);
        }
    }
}

struct TenantStore {
    actors: HashMap<String, EntitySlot>,
    actor_order: VecDeque<String>,
    targets: HashMap<String, Vec<f16>>,
    target_ts: HashMap<String, f64>,
    op_transitions: HashMap<String, u32>,
    threshold_offsets: HashMap<String, f32>,
    allowlist_entities: HashSet<String>,
}

impl TenantStore {
    fn new() -> Self {
        Self {
            actors: HashMap::new(),
            actor_order: VecDeque::new(),
            targets: HashMap::new(),
            target_ts: HashMap::new(),
            op_transitions: HashMap::new(),
            threshold_offsets: HashMap::new(),
            allowlist_entities: HashSet::new(),
        }
    }
}

struct OrtWorker {
    enc_sess: Session,
    step_sess: Session,
}

pub type StepStateOutputs = (Vec<f32>, Vec<f32>, Vec<f32>, Vec<f32>);

pub struct AldersonSidecar {
    pub manifest: ModelManifest,
    pub precision: String,
    _env: ort::environment::Environment,
    tokenizer: Tokenizer,
    pad_id: i64,
    detectors: CompiledDetectors,
    workers: Vec<Mutex<OrtWorker>>,
    next_worker: std::sync::atomic::AtomicUsize,
    tenants: Mutex<HashMap<String, TenantStore>>,
    max_entities: usize,
    pub total_events: std::sync::atomic::AtomicU64,
    pub auto_blocks: std::sync::atomic::AtomicU64,
    pub incident_pages: std::sync::atomic::AtomicU64,
    pub feedback_fp: std::sync::atomic::AtomicU64,
    pub feedback_tp: std::sync::atomic::AtomicU64,
    latencies_ms: Mutex<VecDeque<f64>>,
    hooks: Mutex<Option<Arc<HookDispatcher>>>,
}

fn sha256_path(path: &Path) -> Result<String> {
    let bytes = fs::read(path).with_context(|| format!("reading {:?}", path))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(hex::encode(hasher.finalize()))
}

impl AldersonSidecar {
    pub fn load(
        bundle_dir: &Path,
        precision: &str,
        intra_threads: usize,
        num_workers: usize,
        verify_sha256: bool,
    ) -> Result<Self> {
        let manifest_path = bundle_dir.join("manifest.json");
        let manifest_str = fs::read_to_string(&manifest_path)
            .with_context(|| format!("failed reading manifest {:?}", manifest_path))?;
        let manifest: ModelManifest = serde_json::from_str(&manifest_str)?;

        let enc_name = if precision == "int8" {
            &manifest.int8_encoder
        } else {
            &manifest.default_encoder
        };
        let enc_path = bundle_dir.join(enc_name);
        let step_path = bundle_dir.join(&manifest.state_step);
        let tok_path = bundle_dir.join(&manifest.tokenizer);

        if verify_sha256 {
            for (name, path) in [
                (enc_name.as_str(), &enc_path),
                (manifest.state_step.as_str(), &step_path),
                (manifest.tokenizer.as_str(), &tok_path),
            ] {
                if let Some(expected) = manifest.sha256.get(name) {
                    let got = sha256_path(path)?;
                    if &got != expected {
                        return Err(anyhow!("SHA-256 mismatch for {}: expected {} got {}", name, expected, got));
                    }
                }
            }
        }

        let mut tokenizer = Tokenizer::from_file(&tok_path)
            .map_err(|e| anyhow!("failed loading tokenizer {:?}: {}", tok_path, e))?;
        let _ = tokenizer.with_truncation(Some(tokenizers::TruncationParams {
            max_length: manifest.max_length,
            ..Default::default()
        }));
        let pad_id = tokenizer
            .token_to_id("[PAD]")
            .or_else(|| tokenizer.token_to_id("<pad>"))
            .unwrap_or(0) as i64;

        let env = if let Ok(p) = std::env::var("ORT_DYLIB_PATH") {
            ort::init_from(p)
                .map_err(|e| anyhow!("ort init_from failed: {}", e))?
                .with_name("alderson")
                .build()
                .map_err(|e| anyhow!("ort env build failed: {}", e))?
        } else {
            ort::init()
                .with_name("alderson")
                .build()
                .map_err(|e| anyhow!("ort env build failed: {}", e))?
        };

        let n_w = num_workers.max(1);
        let mut workers = Vec::with_capacity(n_w);
        for _ in 0..n_w {
            let enc_sess = Session::builder(&env)
                .map_err(|e| anyhow!("{}", e))?
                .with_optimization_level(GraphOptimizationLevel::All)
                .map_err(|e| anyhow!("{}", e))?
                .with_intra_threads(intra_threads.max(1))
                .map_err(|e| anyhow!("{}", e))?
                .with_inter_threads(1)
                .map_err(|e| anyhow!("{}", e))?
                .commit_from_file(&enc_path)
                .map_err(|e| anyhow!("failed loading encoder {:?}: {}", enc_path, e))?;
            let step_sess = Session::builder(&env)
                .map_err(|e| anyhow!("{}", e))?
                .with_optimization_level(GraphOptimizationLevel::All)
                .map_err(|e| anyhow!("{}", e))?
                .with_intra_threads(1)
                .map_err(|e| anyhow!("{}", e))?
                .with_inter_threads(1)
                .map_err(|e| anyhow!("{}", e))?
                .commit_from_file(&step_path)
                .map_err(|e| anyhow!("failed loading state step {:?}: {}", step_path, e))?;
            workers.push(Mutex::new(OrtWorker { enc_sess, step_sess }));
        }

        let mut tenants_map = HashMap::new();
        tenants_map.insert("default".to_string(), TenantStore::new());

        Ok(Self {
            manifest,
            precision: precision.to_string(),
            _env: env,
            tokenizer,
            pad_id,
            detectors: CompiledDetectors::new(),
            workers,
            next_worker: std::sync::atomic::AtomicUsize::new(0),
            tenants: Mutex::new(tenants_map),
            max_entities: 100_000,
            total_events: std::sync::atomic::AtomicU64::new(0),
            auto_blocks: std::sync::atomic::AtomicU64::new(0),
            incident_pages: std::sync::atomic::AtomicU64::new(0),
            feedback_fp: std::sync::atomic::AtomicU64::new(0),
            feedback_tp: std::sync::atomic::AtomicU64::new(0),
            latencies_ms: Mutex::new(VecDeque::with_capacity(1024)),
            hooks: Mutex::new(None),
        })
    }

    pub fn attach_hooks(&self, dispatcher: Arc<HookDispatcher>) {
        *self.hooks.lock().unwrap() = Some(dispatcher);
    }

    pub fn hooks_status_json(&self) -> serde_json::Value {
        let dispatcher = self.hooks.lock().unwrap().clone();
        match dispatcher {
            Some(d) => d.status_json(),
            None => HookDispatcher::empty().status_json(),
        }
    }

    pub fn emit_test_hook(&self, hook_name: Option<&str>, tenant_id: &str) -> serde_json::Value {
        let dispatcher = self.hooks.lock().unwrap().clone();
        match dispatcher {
            Some(d) => d.emit_test(hook_name, tenant_id),
            None => serde_json::json!({"status": "no_hooks_configured", "dispatched_hooks": 0}),
        }
    }

    fn pick_bucket(&self, max_tok_len: usize) -> usize {
        for &b in &self.manifest.fixed_buckets {
            if max_tok_len <= b {
                return b;
            }
        }
        self.manifest.max_length
    }

    pub fn encode_batch_raw(&self, texts: &[String]) -> Result<(Vec<f32>, Vec<f32>, usize)> {
        let bsz = texts.len();
        let mut encs = Vec::with_capacity(bsz);
        let mut max_len = 1usize;
        for t in texts {
            let enc = self
                .tokenizer
                .encode(t.as_str(), true)
                .map_err(|e| anyhow!("tokenize error: {}", e))?;
            max_len = max_len.max(enc.len());
            encs.push(enc);
        }
        let bucket = self.pick_bucket(max_len);
        let mut ids = vec![self.pad_id; bsz * bucket];
        let mut mask = vec![0i64; bsz * bucket];
        for (i, e) in encs.iter().enumerate() {
            let e_ids = e.get_ids();
            let e_mask = e.get_attention_mask();
            let n = e_ids.len().min(bucket);
            let off = i * bucket;
            for j in 0..n {
                ids[off + j] = e_ids[j] as i64;
                mask[off + j] = e_mask[j] as i64;
            }
        }
        let ids_t = Tensor::from_array(([bsz, bucket], ids))?;
        let mask_t = Tensor::from_array(([bsz, bucket], mask))?;

        let w_idx = self.next_worker.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % self.workers.len();
        let mut worker = self.workers[w_idx].lock().unwrap();
        let outputs = worker.enc_sess.run(ort::inputs![
            "input_ids" => ids_t,
            "attention_mask" => mask_t,
        ])?;
        let (_, emb_slice) = outputs["event_emb"].try_extract_tensor::<f32>()?;
        let (_, zb_slice) = outputs["base_logit"].try_extract_tensor::<f32>()?;
        Ok((emb_slice.to_vec(), zb_slice.to_vec(), bucket))
    }

    pub fn step_state_raw(
        &self,
        bsz: usize,
        u_t: Vec<f32>,
        f_t: Vec<f32>,
        dt_t: Vec<f32>,
        state_prev: Vec<f32>,
        z_base_t: Vec<f32>,
    ) -> Result<StepStateOutputs> {
        let ctx_dim = self.manifest.ctx_dim;
        let d = self.manifest.embed_dim;
        let h = self.manifest.num_heads;
        let hs = self.manifest.head_state_dim;

        let u_ten = Tensor::from_array(([bsz, d], u_t))?;
        let f_ten = Tensor::from_array(([bsz, ctx_dim], f_t))?;
        let dt_ten = Tensor::from_array(([bsz], dt_t))?;
        let st_ten = Tensor::from_array(([bsz, h, hs], state_prev))?;
        let zb_ten = Tensor::from_array(([bsz], z_base_t))?;

        let w_idx = self.next_worker.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % self.workers.len();
        let mut worker = self.workers[w_idx].lock().unwrap();
        let outputs = worker.step_sess.run(ort::inputs![
            "u_t" => u_ten,
            "f_t" => f_ten,
            "dt_t" => dt_ten,
            "state_prev" => st_ten,
            "z_base_t" => zb_ten,
        ])?;
        let (_, ev_l) = outputs["event_logit"].try_extract_tensor::<f32>()?;
        let (_, ent_l) = outputs["entity_logit"].try_extract_tensor::<f32>()?;
        let (_, stg_l) = outputs["stage_logits"].try_extract_tensor::<f32>()?;
        let (_, st_next) = outputs["next_state"].try_extract_tensor::<f32>()?;
        Ok((ev_l.to_vec(), ent_l.to_vec(), stg_l.to_vec(), st_next.to_vec()))
    }

    pub fn score_event(&self, req: &ScoreEventRequest) -> Result<ScoreDecision> {
        let t0 = Instant::now();
        let now_ts = req.ts.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(0.0)
        });
        let canon = self.detectors.canonicalize(&req.raw);
        let surface = self.detectors.detect_surface(&canon, &req.surface);
        let target_id = self
            .detectors
            .extract_target(&canon, &surface, req.target_id.as_deref());
        let (syntax_flags, syntax_hit, syntax_evidence, sql_in_prose) =
            self.detectors
                .check_syntax(&req.raw, &canon, &surface, req.route_expected_prose);

        let state_elems = self.manifest.num_heads * self.manifest.head_state_dim;
        let (f_vec, dt_sec, actor_state_prev, target_state_prev, target_dt, prior_hi, prev_ent_s, is_al, thr_off, err_1m) = {
            let mut tmap = self.tenants.lock().unwrap();
            let tenant = tmap
                .entry(req.tenant_id.clone())
                .or_insert_with(TenantStore::new);
            let is_al = tenant.allowlist_entities.contains(&req.entity_id);
            let thr_off = *tenant.threshold_offsets.get(&surface).unwrap_or(&0.0);

            if !tenant.actors.contains_key(&req.entity_id) {
                if tenant.actors.len() >= self.max_entities {
                    if let Some(old_k) = tenant.actor_order.pop_front() {
                        tenant.actors.remove(&old_k);
                    }
                }
                tenant.actor_order.push_back(req.entity_id.clone());
                tenant
                    .actors
                    .insert(req.entity_id.clone(), EntitySlot::new(state_elems, now_ts));
            }
            let slot = tenant.actors.get_mut(&req.entity_id).unwrap();
            let dt = (now_ts - slot.last_ts).max(0.0) as f32;
            let prev_err = slot.last_was_err;
            slot.last_ts = now_ts;

            let mut f = [0.0f32; CONTEXT_FEATURE_DIM];
            f[..8].copy_from_slice(&syntax_flags);

            let is_denied = self.detectors.denied_re.is_match(&canon)
                || matches!(req.http_status, Some(401) | Some(403));
            let is_4xx = matches!(req.http_status, Some(400..=499)) || is_denied;
            let is_5xx = matches!(req.http_status, Some(500..=599));
            let is_2xx = matches!(req.http_status, Some(200..=299))
                || (canon.contains("status=Success") && !is_denied);
            let is_priv = self.detectors.priv_re.is_match(&canon);
            f[8] = if is_2xx { 1.0 } else { 0.0 };
            f[9] = if is_4xx { 1.0 } else { 0.0 };
            f[10] = if is_5xx { 1.0 } else { 0.0 };
            f[11] = if is_denied { 1.0 } else { 0.0 };
            f[12] = if is_priv { 1.0 } else { 0.0 };
            f[13] = if prev_err && is_2xx { 1.0 } else { 0.0 };
            slot.last_was_err = is_4xx || is_5xx || is_denied;

            let surf_idx = match surface.as_str() {
                "http_waf" => 14,
                "cloud_iam" => 15,
                "host_ebpf" => 16,
                "mcp_agent" => 17,
                _ => 15,
            };
            f[surf_idx] = 1.0;

            let age_days = ((now_ts - slot.first_ts).max(0.0) / 86400.0) as f32;
            f[18] = 0.0;
            f[19] = 1.0 / (1.0 + 0.5 * (slot.win_events.len() as f32));
            f[20] = ((1.0 + age_days).ln() / 5.5).min(1.0);
            f[21] = if self.detectors.auto_role_re.is_match(&req.entity_role)
                || req.route_expected_prose
                || sql_in_prose
            {
                1.0
            } else {
                0.0
            };
            f[22] = req.asset_criticality.clamp(0.0, 1.0);

            f[23] = ((1.0 + dt).ln() / 8.0).min(1.0);
            f[24] = if dt > 0.0 && dt < 2.0 { 1.0 } else { 0.0 };
            f[25] = if (10.0..=60.0).contains(&dt) { 1.0 } else { 0.0 };
            f[26] = if dt > 300.0 { 1.0 } else { 0.0 };
            f[27] = if self.detectors.egress_re.is_match(&canon) { 1.0 } else { 0.0 };

            let cur_op = self
                .detectors
                .op_re
                .captures(&canon)
                .map(|c| c[1].to_string())
                .unwrap_or_default();
            let cutoff_15m = now_ts - 900.0;
            let cutoff_1m = now_ts - 60.0;
            while let Some(front) = slot.win_events.front() {
                if front.0 < cutoff_15m {
                    slot.win_events.pop_front();
                } else {
                    break;
                }
            }
            let prior_err_15m = slot.win_events.iter().filter(|x| x.3).count();
            let prior_err_ops: HashSet<&str> = slot
                .win_events
                .iter()
                .filter(|x| x.3 && !x.1.is_empty())
                .map(|x| x.1.as_str())
                .collect();
            let rec2priv = prior_err_15m >= 2 && prior_err_ops.len() >= 2 && is_priv && is_2xx;
            if slot.win_events.len() == 64 {
                slot.win_events.pop_front();
            }
            slot.win_events
                .push_back((now_ts, cur_op.clone(), target_id.clone(), is_denied, is_priv));

            let cnt_15m = slot.win_events.len() as f32;
            let cnt_1m = slot.win_events.iter().filter(|x| x.0 >= cutoff_1m).count() as f32;
            let uniq_ops: HashSet<&str> = slot
                .win_events
                .iter()
                .filter(|x| !x.1.is_empty())
                .map(|x| x.1.as_str())
                .collect();
            let uniq_tgts: HashSet<&str> = slot
                .win_events
                .iter()
                .filter(|x| !x.2.starts_with("surface:"))
                .map(|x| x.2.as_str())
                .collect();
            let err_15m = slot.win_events.iter().filter(|x| x.3).count() as f32;
            let err_1m = slot
                .win_events
                .iter()
                .filter(|x| x.3 && x.0 >= cutoff_1m)
                .count();
            let priv_15m = slot.win_events.iter().filter(|x| x.4).count() as f32;

            let burst = ((cnt_1m - slot.ewma_rate_1m) / (1.0 + slot.ewma_rate_1m)).max(0.0);
            slot.ewma_rate_1m = if slot.ewma_rate_1m > 0.0 {
                0.85 * slot.ewma_rate_1m + 0.15 * cnt_1m
            } else {
                cnt_1m
            };

            let prev_op_owned = slot.last_op.clone();
            if !cur_op.is_empty() {
                slot.last_op = cur_op.clone();
            }
            let prior_hi = slot.high_hits;
            let prev_ent_s = slot.last_ent_score;
            let mut a_st = slot.state_f32();

            let mut trans_rarity = 0.0f32;
            if !prev_op_owned.is_empty() && !cur_op.is_empty() && prev_op_owned != cur_op {
                let bg = format!("{}->{}", prev_op_owned, cur_op);
                let cnt = *tenant.op_transitions.get(&bg).unwrap_or(&0);
                trans_rarity = 1.0 / (1.0 + cnt as f32).sqrt();
                tenant.op_transitions.insert(bg, cnt + 1);
            }

            f[28] = ((1.0 + cnt_1m).ln() / 4.5).min(1.0);
            f[29] = ((1.0 + cnt_15m).ln() / 5.5).min(1.0);
            f[30] = (burst / 5.0).min(1.0);
            f[31] = ((1.0 + uniq_ops.len() as f32).ln() / 3.2).min(1.0);
            f[32] = ((1.0 + uniq_tgts.len() as f32).ln() / 3.5).min(1.0);
            f[33] = err_15m / cnt_15m.max(1.0);
            f[34] = if rec2priv { 1.0 } else { 0.0 };
            f[35] = trans_rarity;
            f[36] = ((1.0 + priv_15m).ln() / 3.2).min(1.0);

            let t_prev_fp16 = tenant.targets.get(&target_id);
            let t_st: Vec<f32> = match t_prev_fp16 {
                Some(v) => v.iter().map(|x| x.to_f32()).collect(),
                None => vec![0.0f32; state_elems],
            };
            let t_dt = match tenant.target_ts.get(&target_id) {
                Some(&prev_t) => (now_ts - prev_t).max(0.0) as f32,
                None => 0.0,
            };
            tenant.target_ts.insert(target_id.clone(), now_ts);

            if target_id.starts_with("pod:") || target_id.starts_with("host:") || target_id.starts_with("res:") {
                let hs = self.manifest.head_state_dim;
                for h_i in 0..self.manifest.num_heads {
                    let base = h_i * hs;
                    for r_i in 208..hs {
                        if t_st[base + r_i] > a_st[base + r_i] {
                            a_st[base + r_i] = t_st[base + r_i];
                        }
                    }
                }
            }

            (f[..self.manifest.ctx_dim].to_vec(), dt, a_st, t_st, t_dt, prior_hi, prev_ent_s, is_al, thr_off, err_1m)
        };

        let (u_vec, zb_vec, _bucket) = self.encode_batch_raw(std::slice::from_ref(&canon))?;
        let base_score = zb_vec[0];

        let mut u2 = Vec::with_capacity(u_vec.len() * 2);
        u2.extend_from_slice(&u_vec);
        u2.extend_from_slice(&u_vec);
        let mut f2 = Vec::with_capacity(f_vec.len() * 2);
        f2.extend_from_slice(&f_vec);
        f2.extend_from_slice(&f_vec);
        let dt2 = vec![dt_sec, target_dt];
        let mut st2 = Vec::with_capacity(state_elems * 2);
        st2.extend_from_slice(&actor_state_prev);
        st2.extend_from_slice(&target_state_prev);
        let zb2 = vec![base_score, base_score];

        let (ev_s, ent_s, stg_s, st_next) = self.step_state_raw(2, u2, f2, dt2, st2, zb2)?;
        let event_score = ev_s[0];
        let actor_ent_score = ent_s[0];
        let target_ent_score = ent_s[1];

        let is_specific_asset =
            target_id.starts_with("pod:") || target_id.starts_with("host:") || target_id.starts_with("res:");
        let eff_ent_score = if is_specific_asset && (syntax_hit || event_score >= 0.0) {
            actor_ent_score.max(target_ent_score)
        } else {
            actor_ent_score
        };

        let mut active_stages: Vec<(String, f32)> = (0..NUM_STAGES)
            .filter_map(|i| {
                let p = 1.0 / (1.0 + (-stg_s[i].clamp(-20.0, 20.0)).exp());
                if p >= 0.45 {
                    Some((STAGE_NAMES[i].to_string(), (p * 1000.0).round() / 1000.0))
                } else {
                    None
                }
            })
            .collect();
        active_stages.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        active_stages.truncate(4);

        let is_benign_sql_prose = sql_in_prose && !syntax_hit;
        let is_cloud_audit_tamper = surface == "cloud_iam"
            && !canon.contains("status=Failure")
            && self.detectors.cloud_tamper_re.is_match(&canon);
        let is_http_auth_bruteforce = surface == "http_waf"
            && matches!(req.http_status, Some(401) | Some(403))
            && err_1m >= 10;
        let ent_thr = self.manifest.default_threshold.max(0.0) + thr_off;
        let is_borderline = eff_ent_score >= ent_thr && !is_benign_sql_prose;
        let tier = if is_al {
            "allowlisted"
        } else if is_benign_sql_prose {
            "allow"
        } else if syntax_hit {
            "auto_block"
        } else if is_cloud_audit_tamper
            || is_http_auth_bruteforce
            || eff_ent_score >= ent_thr + 0.85
            || (is_borderline && prior_hi >= 1)
        {
            "incident_page"
        } else if is_borderline || event_score >= ent_thr - 1.0 {
            "verify"
        } else if event_score >= ent_thr - 2.0 {
            "watch"
        } else {
            "allow"
        }
        .to_string();

        let delta_s = eff_ent_score - prev_ent_s;
        let top_stage = active_stages
            .first()
            .map(|x| x.0.clone())
            .unwrap_or_else(|| "none".to_string());

        let top_evidence = {
            let mut tmap = self.tenants.lock().unwrap();
            let tenant = tmap.get_mut(&req.tenant_id).unwrap();
            let slot = tenant.actors.get_mut(&req.entity_id).unwrap();
            if !is_benign_sql_prose {
                slot.set_state_f32(&st_next[..state_elems]);
                slot.last_ent_score = eff_ent_score;
                if is_borderline {
                    slot.high_hits += 1;
                }
                if syntax_hit || is_borderline || delta_s >= 0.5 {
                    slot.evidence.push(EvidenceItem {
                        ts: now_ts,
                        surface: surface.clone(),
                        event_score,
                        entity_score: eff_ent_score,
                        delta_score: delta_s,
                        top_stage,
                        syntax_evidence: syntax_evidence.clone(),
                    });
                    slot.evidence.sort_by(|a, b| {
                        b.delta_score
                            .partial_cmp(&a.delta_score)
                            .unwrap_or(std::cmp::Ordering::Equal)
                    });
                    slot.evidence.truncate(5);
                }
            }
            let out_ev = if matches!(tier.as_str(), "auto_block" | "incident_page" | "verify") {
                slot.evidence.iter().take(3).cloned().collect()
            } else {
                Vec::new()
            };
            if !is_benign_sql_prose {
                let t_fp16: Vec<f16> = st_next[state_elems..state_elems * 2]
                    .iter()
                    .map(|&v| f16::from_f32(v))
                    .collect();
                tenant.targets.insert(target_id.clone(), t_fp16);
            }
            out_ev
        };

        let latency_ms = t0.elapsed().as_secs_f64() * 1000.0;
        self.total_events.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if tier == "auto_block" {
            self.auto_blocks.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        } else if tier == "incident_page" {
            self.incident_pages.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        {
            let mut lats = self.latencies_ms.lock().unwrap();
            if lats.len() == 1024 {
                lats.pop_front();
            }
            lats.push_back(latency_ms);
        }

        let decision = ScoreDecision {
            tenant_id: req.tenant_id.clone(),
            entity_id: req.entity_id.clone(),
            target_id,
            ts: now_ts,
            dt_sec,
            surface,
            tier,
            event_score,
            entity_score: eff_ent_score,
            target_entity_score: target_ent_score,
            base_score,
            syntax_hit,
            syntax_evidence,
            active_stages,
            latency_ms,
            top_evidence,
        };
        let dispatcher = self.hooks.lock().unwrap().clone();
        if let Some(dispatcher) = dispatcher {
            dispatcher.emit(&decision);
        }
        Ok(decision)
    }

    pub fn record_feedback(
        &self,
        tenant_id: &str,
        surface: &str,
        is_false_positive: bool,
        entity_id: Option<&str>,
    ) -> serde_json::Value {
        let mut tmap = self.tenants.lock().unwrap();
        let tenant = tmap
            .entry(tenant_id.to_string())
            .or_insert_with(TenantStore::new);
        let cur = tenant.threshold_offsets.entry(surface.to_string()).or_insert(0.0);
        if is_false_positive {
            self.feedback_fp.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            *cur = (*cur + 0.15).min(0.75);
            if let Some(eid) = entity_id {
                tenant.allowlist_entities.insert(eid.to_string());
            }
        } else {
            self.feedback_tp.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            *cur = (*cur - 0.05).max(0.0);
        }
        serde_json::json!({
            "status": "recorded",
            "tenant_id": tenant_id,
            "surface": surface,
            "is_false_positive": is_false_positive,
            "threshold_offset": *cur,
        })
    }

    pub fn health_json(&self) -> serde_json::Value {
        let (active_tenants, active_entities, active_targets) = {
            let tmap = self.tenants.lock().unwrap();
            let active_entities: usize = tmap.values().map(|t| t.actors.len()).sum();
            let active_targets: usize = tmap.values().map(|t| t.targets.len()).sum();
            (tmap.len(), active_entities, active_targets)
        };
        let ram_kb = ((active_entities + active_targets) * self.manifest.state_bytes_fp16) as f64 / 1024.0;
        let lats: Vec<f64> = self.latencies_ms.lock().unwrap().iter().copied().collect();
        let (p50, p99) = percentiles(&lats);
        let dispatcher = self.hooks.lock().unwrap().clone();
        let (hooks_cfg, hooks_del, hooks_fail, hooks_drop, hooks_dedup) = dispatcher
            .map(|d| d.summary_counts())
            .unwrap_or((0, 0, 0, 0, 0));
        serde_json::json!({
            "status": "ok",
            "schema_version": self.manifest.schema_version,
            "version": self.manifest.version,
            "backend": format!("rust-ort-{}", self.precision),
            "ctx_dim": self.manifest.ctx_dim,
            "workers": self.workers.len(),
            "bytes_per_entity": self.manifest.state_bytes_fp16,
            "active_tenants": active_tenants,
            "active_entities": active_entities,
            "active_targets": active_targets,
            "entity_state_ram_kb": (ram_kb * 10.0).round() / 10.0,
            "total_events_scored": self.total_events.load(std::sync::atomic::Ordering::Relaxed),
            "auto_blocks": self.auto_blocks.load(std::sync::atomic::Ordering::Relaxed),
            "incident_pages": self.incident_pages.load(std::sync::atomic::Ordering::Relaxed),
            "p50_latency_ms": (p50 * 1000.0).round() / 1000.0,
            "p99_latency_ms": (p99 * 1000.0).round() / 1000.0,
            "hooks": {
                "configured": hooks_cfg,
                "delivered": hooks_del,
                "failed": hooks_fail,
                "dropped": hooks_drop,
                "deduped": hooks_dedup,
            }
        })
    }

    pub fn prometheus_metrics(&self) -> String {
        let h = self.health_json();
        let mut out = format!(
            "# HELP alderson_events_total Total events scored by Alderson sidecar\n\
             # TYPE alderson_events_total counter\n\
             alderson_events_total {}\n\
             # HELP alderson_active_entities Active entities in 2 KB FP16 state store\n\
             # TYPE alderson_active_entities gauge\n\
             alderson_active_entities {}\n\
             # HELP alderson_latency_p50_ms Median scoring latency in ms\n\
             # TYPE alderson_latency_p50_ms gauge\n\
             alderson_latency_p50_ms {}\n\
             # HELP alderson_latency_p99_ms p99 scoring latency in ms\n\
             # TYPE alderson_latency_p99_ms gauge\n\
             alderson_latency_p99_ms {}\n\
             alderson_decisions_total{{tier=\"auto_block\"}} {}\n\
             alderson_decisions_total{{tier=\"incident_page\"}} {}\n\
             alderson_feedback_total{{label=\"false_positive\"}} {}\n\
             alderson_feedback_total{{label=\"true_positive\"}} {}\n",
            h["total_events_scored"],
            h["active_entities"],
            h["p50_latency_ms"],
            h["p99_latency_ms"],
            h["auto_blocks"],
            h["incident_pages"],
            self.feedback_fp.load(std::sync::atomic::Ordering::Relaxed),
            self.feedback_tp.load(std::sync::atomic::Ordering::Relaxed),
        );
        let dispatcher = self.hooks.lock().unwrap().clone();
        if let Some(d) = dispatcher {
            out.push_str(&d.prometheus_lines());
        }
        out
    }

    pub fn run_native_benchmark(self: &Arc<Self>, iters: usize) -> Result<serde_json::Value> {
        let sample_l64 = vec![
            "method=GET path=/api/v1/catalog query=page=2&sort=price status=200".to_string(),
        ];
        let sample_sqli = vec![
            "method=GET path=/search query=q=1' UNION SELECT username,password FROM users-- status=200".to_string(),
        ];
        let sample_l128 = vec![
            "method=POST path=/api/v1/checkout/confirm query=locale=en-US&currency=USD&session=849102 body=item_id=8491&qty=2&coupon=WINTER2026&shipping=express&warehouse=eu-west-1&notes=leave_at_front_door_please status=200".to_string(),
        ];

        for _ in 0..20 {
            let _ = self.encode_batch_raw(&sample_l64)?;
        }
        let mut lat_enc_64 = Vec::with_capacity(iters);
        for _ in 0..iters {
            let t0 = Instant::now();
            let _ = self.encode_batch_raw(&sample_l64)?;
            lat_enc_64.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        let (enc64_p50, enc64_p99) = percentiles(&lat_enc_64);

        let mut lat_enc_128 = Vec::with_capacity(iters);
        for _ in 0..iters {
            let t0 = Instant::now();
            let _ = self.encode_batch_raw(&sample_l128)?;
            lat_enc_128.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        let (enc128_p50, enc128_p99) = percentiles(&lat_enc_128);

        let req_ben = ScoreEventRequest {
            raw: "GET /api/v1/catalog?page=2&sort=price HTTP/1.1".to_string(),
            entity_id: "bench-client-1".to_string(),
            tenant_id: "bench".to_string(),
            surface: "http_waf".to_string(),
            target_id: None,
            ts: Some(1_720_000_000.0),
            http_status: Some(200),
            entity_role: "human".to_string(),
            asset_criticality: 0.5,
            route_expected_prose: false,
            format: None,
        };
        for i in 0..20 {
            let mut r = req_ben.clone();
            r.ts = Some(1_720_000_000.0 + i as f64);
            let _ = self.score_event(&r)?;
        }
        let mut lat_e2e = Vec::with_capacity(iters);
        for i in 0..iters {
            let mut r = req_ben.clone();
            r.ts = Some(1_720_000_100.0 + i as f64 * 2.0);
            let t0 = Instant::now();
            let _ = self.score_event(&r)?;
            lat_e2e.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        let (e2e_p50, e2e_p99) = percentiles(&lat_e2e);

        let batch32: Vec<String> = (0..32)
            .map(|i| if i % 4 == 0 { sample_sqli[0].clone() } else { sample_l64[0].clone() })
            .collect();
        for _ in 0..5 {
            let _ = self.encode_batch_raw(&batch32)?;
        }
        let n_batches = 40usize;
        let t_b0 = Instant::now();
        let total_done = if self.workers.len() > 1 {
            let mut handles = Vec::with_capacity(self.workers.len());
            let per_w = n_batches / self.workers.len();
            for _ in 0..self.workers.len() {
                let me = Arc::clone(self);
                let b = batch32.clone();
                handles.push(std::thread::spawn(move || -> Result<usize> {
                    for _ in 0..per_w {
                        let _ = me.encode_batch_raw(&b)?;
                    }
                    Ok(per_w * 32)
                }));
            }
            let mut sum = 0usize;
            for h in handles {
                sum += h.join().unwrap()?;
            }
            sum
        } else {
            for _ in 0..n_batches {
                let _ = self.encode_batch_raw(&batch32)?;
            }
            n_batches * 32
        };
        let ev_sec = total_done as f64 / t_b0.elapsed().as_secs_f64();
        let (_, zb_ben, _) = self.encode_batch_raw(&sample_l64)?;
        let (_, zb_atk, _) = self.encode_batch_raw(&sample_sqli)?;
        Ok(serde_json::json!({
            "precision": self.precision,
            "workers": self.workers.len(),
            "enc_b1_l64_p50_ms": round3(enc64_p50),
            "enc_b1_l64_p99_ms": round3(enc64_p99),
            "enc_b1_l128_p50_ms": round3(enc128_p50),
            "enc_b1_l128_p99_ms": round3(enc128_p99),
            "e2e_b1_l64_p50_ms": round3(e2e_p50),
            "e2e_b1_l64_p99_ms": round3(e2e_p99),
            "b32_throughput_ev_per_sec": ev_sec.round(),
            "sample_benign_score": zb_ben[0],
            "sample_attack_score": zb_atk[0],
        }))
    }
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

pub fn percentiles(vals: &[f64]) -> (f64, f64) {
    if vals.is_empty() {
        return (0.0, 0.0);
    }
    let mut s = vals.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let p50 = s[s.len() / 2];
    let p99 = s[((s.len() as f64 * 0.99) as usize).min(s.len() - 1)];
    (p50, p99)
}

pub fn resolve_default_ort_dylib() -> Option<PathBuf> {
    if std::env::var_os("ORT_DYLIB_PATH").is_some() {
        return None;
    }
    let candidates = [
        "/usr/local/lib/libonnxruntime.so",
        "/usr/lib/libonnxruntime.so",
        "/opt/homebrew/lib/libonnxruntime.dylib",
    ];
    for c in candidates {
        let p = PathBuf::from(c);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

const HTTP_BOILERPLATE_HEADERS: &[&str] = &[
    "accept",
    "accept-language",
    "accept-encoding",
    "accept-charset",
    "connection",
    "keep-alive",
    "pragma",
    "cache-control",
    "upgrade-insecure-requests",
    "dnt",
    "content-length",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "sec-fetch-user",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
];

fn filter_http_header(name: &str, val: &str) -> Option<String> {
    let low = name.to_ascii_lowercase();
    if val.is_empty() || HTTP_BOILERPLATE_HEADERS.contains(&low.as_str()) {
        return None;
    }
    if low == "host"
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    {
        return None;
    }
    if low == "cookie" {
        let mut susp: Vec<&str> = Vec::new();
        for pair in val.split(';') {
            let ps = pair.trim();
            if ps.is_empty() {
                continue;
            }
            let benign = if let Some((ck, cv)) = ps.split_once('=') {
                let ck_s = ck.trim();
                let cv_s = cv.trim();
                !ck_s.is_empty()
                    && ck_s.len() <= 64
                    && cv_s.len() <= 128
                    && !ck_s.contains("..")
                    && !cv_s.contains("..")
                    && ck_s
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
                    && cv_s
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
            } else {
                ps.len() <= 64
                    && ps
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
            };
            if !benign {
                susp.push(ps);
            }
        }
        if susp.is_empty() {
            return None;
        }
        let joined = susp.join("; ");
        return Some(format!("{}:{}", name, truncate_utf8(&joined, 180)));
    }
    if low == "referer" || low == "origin" {
        let vlow = val.to_ascii_lowercase();
        if vlow.starts_with("http://") || vlow.starts_with("https://") {
            if let Some((_, after)) = val.split_once("://") {
                let path = match after.split_once('/') {
                    Some((_, rest)) if !rest.is_empty() => format!("/{}", rest),
                    _ => return None,
                };
                return Some(format!("{}:{}", name, truncate_utf8(&path, 180)));
            }
        }
    }
    Some(format!("{}:{}", name, truncate_utf8(val, 180)))
}

fn clean_json_str(v: Option<&serde_json::Value>, max_bytes: usize) -> String {
    let raw = match v {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Number(n)) => n.to_string(),
        Some(serde_json::Value::Bool(b)) => b.to_string(),
        _ => return String::new(),
    };
    let s = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.is_empty() || matches!(s.as_str(), "-" | "null" | "None" | "{}" | "[]") {
        return String::new();
    }
    if s.len() > max_bytes {
        format!("{}...", truncate_utf8(&s, max_bytes))
    } else {
        s
    }
}

fn short_aws_service(s: &str) -> &str {
    s.strip_suffix(".amazonaws.com").unwrap_or(s)
}

fn flatten_json_kv(v: &serde_json::Value, prefix: &str, out: &mut Vec<String>, max_items: usize) {
    if out.len() >= max_items {
        return;
    }
    match v {
        serde_json::Value::Object(map) => {
            for (k, val) in map {
                if out.len() >= max_items {
                    break;
                }
                let key = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{}.{}", prefix, k)
                };
                if val.is_object() || val.is_array() {
                    flatten_json_kv(val, &key, out, max_items);
                } else {
                    let cs = clean_json_str(Some(val), 120);
                    if !cs.is_empty() {
                        out.push(format!("{}={}", key, cs));
                    }
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr.iter().take(3) {
                if out.len() >= max_items {
                    break;
                }
                flatten_json_kv(item, prefix, out, max_items);
            }
        }
        _ => {
            let cs = clean_json_str(Some(v), 120);
            if !cs.is_empty() {
                if prefix.is_empty() {
                    out.push(cs);
                } else {
                    out.push(format!("{}={}", prefix, cs));
                }
            }
        }
    }
}

fn canonicalize_json_value(root: &serde_json::Value) -> Option<String> {
    let mut obj = root.as_object()?;
    if let Some(serde_json::Value::Object(inner)) = obj.get("result") {
        if obj.len() <= 4 {
            obj = inner;
        }
    }
    if let Some(serde_json::Value::Array(recs)) = obj.get("Records") {
        let mut lines = Vec::new();
        for r in recs.iter().take(20) {
            if let Some(c) = canonicalize_json_value(r) {
                lines.push(c);
            }
        }
        if !lines.is_empty() {
            return Some(lines.join("\n"));
        }
    }

    // 1. MCP tool-call telemetry
    let is_mcp_rpc = obj.get("jsonrpc").and_then(|v| v.as_str()) == Some("2.0")
        && obj
            .get("method")
            .and_then(|v| v.as_str())
            .map(|m| m.starts_with("tools/") || m.starts_with("resources/") || m.starts_with("prompts/"))
            .unwrap_or(false);
    if is_mcp_rpc || obj.contains_key("mcp_server") || (obj.contains_key("tool_name") && (obj.contains_key("agent_id") || obj.contains_key("arguments"))) {
        let params = obj.get("params").and_then(|v| v.as_object());
        let server = clean_json_str(obj.get("mcp_server").or_else(|| obj.get("server")).or_else(|| params.and_then(|p| p.get("server"))), 48);
        let tool = clean_json_str(obj.get("tool_name").or_else(|| obj.get("tool")).or_else(|| params.and_then(|p| p.get("name"))).or_else(|| obj.get("method")), 64);
        let actor = clean_json_str(obj.get("agent_id").or_else(|| obj.get("actor")), 64);
        let mut args_out = Vec::new();
        if let Some(a) = obj.get("arguments").or_else(|| params.and_then(|p| p.get("arguments"))) {
            flatten_json_kv(a, "", &mut args_out, 8);
        }
        let mut parts = vec![format!(
            "op=mcp:{}:{}",
            if server.is_empty() { "mcp" } else { &server },
            if tool.is_empty() { "call" } else { &tool }
        )];
        if !actor.is_empty() {
            parts.push(format!("actor=Agent/{}", actor));
        }
        if !args_out.is_empty() {
            parts.push(format!("args={}", args_out.join(" ")));
        }
        return Some(parts.join(" "));
    }

    // 2. AWS CloudTrail
    if obj.contains_key("eventSource") && obj.contains_key("eventName") {
        let svc_raw = clean_json_str(obj.get("eventSource"), 80);
        let svc = short_aws_service(&svc_raw);
        let op = clean_json_str(obj.get("eventName"), 80);
        let full_op = if !svc.is_empty() && !op.is_empty() {
            format!("{}:{}", svc, op)
        } else if !op.is_empty() {
            op
        } else {
            "cloud_api".to_string()
        };
        let err = clean_json_str(obj.get("errorCode"), 64);
        let msg = clean_json_str(obj.get("errorMessage"), 180);
        let status = if err.is_empty() { "Success" } else { "Failure" };
        let uid = obj.get("userIdentity").and_then(|v| v.as_object());
        let utype = clean_json_str(uid.and_then(|u| u.get("type")), 32);
        let mut uname = clean_json_str(
            uid.and_then(|u| u.get("userName").or_else(|| u.get("arn")).or_else(|| u.get("principalId"))),
            96,
        );
        if uname.contains("arn:aws:") {
            if let Some(last) = uname.rsplit(':').next() {
                uname = last.to_string();
            }
        }
        let actor = match (utype.is_empty(), uname.is_empty()) {
            (false, false) => format!("{}/{}", utype, uname),
            (false, true) => utype,
            (true, false) => uname,
            (true, true) => String::new(),
        };
        let mfa = uid
            .and_then(|u| u.get("sessionContext"))
            .and_then(|s| s.get("attributes"))
            .and_then(|a| a.get("mfaAuthenticated"))
            .and_then(|v| v.as_str())
            .map(|s| if s.eq_ignore_ascii_case("true") { "1" } else { "0" })
            .unwrap_or("0");
        let ip = clean_json_str(obj.get("sourceIPAddress"), 48);
        let ua = clean_json_str(obj.get("userAgent"), 100);
        let mut req_kv = Vec::new();
        if let Some(rp) = obj.get("requestParameters") {
            flatten_json_kv(rp, "", &mut req_kv, 8);
        }
        let mut parts = vec![format!("op={}", full_op), format!("status={}", status)];
        if !err.is_empty() {
            parts.push(format!("err={}", err));
        }
        if !actor.is_empty() {
            parts.push(format!("actor={}", actor));
        }
        parts.push(format!("mfa={}", mfa));
        if !ip.is_empty() {
            parts.push(format!("ip={}", ip));
        }
        if !ua.is_empty() {
            parts.push(format!("ua={}", ua));
        }
        if !req_kv.is_empty() {
            parts.push(format!("req={}", req_kv.join(" ")));
        }
        if !msg.is_empty() {
            parts.push(format!("msg={}", msg));
        }
        return Some(parts.join(" "));
    }

    // 3. Kubernetes Audit
    if obj.contains_key("verb") && (obj.contains_key("objectRef") || obj.contains_key("requestURI")) {
        let verb = clean_json_str(obj.get("verb"), 32);
        let oref = obj.get("objectRef").and_then(|v| v.as_object());
        let res = clean_json_str(oref.and_then(|r| r.get("resource")), 48);
        let sub = clean_json_str(oref.and_then(|r| r.get("subresource")), 32);
        let res_full = if !sub.is_empty() {
            format!("{}/{}", res, sub)
        } else {
            res
        };
        let ns = clean_json_str(oref.and_then(|r| r.get("namespace")), 48);
        let name = clean_json_str(oref.and_then(|r| r.get("name")), 64);
        let actor = clean_json_str(obj.get("user").and_then(|u| u.get("username")), 80);
        let code = clean_json_str(obj.get("responseStatus").and_then(|r| r.get("code")), 16);
        let mut parts = vec![format!("op=k8s:{}:{}", verb, res_full)];
        if !ns.is_empty() {
            parts.push(format!("ns={}", ns));
        }
        if !name.is_empty() {
            parts.push(format!("target={}", name));
        }
        if !code.is_empty() {
            parts.push(format!("status={}", code));
        }
        if !actor.is_empty() {
            parts.push(format!("actor={}", actor));
        }
        return Some(parts.join(" "));
    }

    // 4. Tetragon eBPF
    for key in ["process_exec", "process_kprobe", "process_exit", "process_connect"] {
        if let Some(payload) = obj.get(key).and_then(|v| v.as_object()) {
            let proc = payload.get("process").and_then(|v| v.as_object());
            let bin = clean_json_str(proc.and_then(|p| p.get("binary")), 120);
            let cmd = clean_json_str(proc.and_then(|p| p.get("arguments")), 280);
            let parent = clean_json_str(payload.get("parent").and_then(|p| p.get("binary")), 96);
            let pod = clean_json_str(proc.and_then(|p| p.get("pod")).and_then(|p| p.get("name")), 64);
            let mut parts = vec![format!("op={}", key)];
            if !bin.is_empty() {
                parts.push(format!("bin={}", bin));
            }
            if !cmd.is_empty() {
                parts.push(format!("cmd={}", cmd));
            }
            if !parent.is_empty() {
                parts.push(format!("parent={}", parent));
            }
            if !pod.is_empty() {
                parts.push(format!("pod={}", pod));
            }
            return Some(parts.join(" "));
        }
    }

    // 5. NetFlow JSON
    if obj.contains_key("bytes_in") && obj.contains_key("bytes_out") && (obj.contains_key("dst_port") || obj.contains_key("protocol") || obj.contains_key("proto")) {
        let proto = clean_json_str(obj.get("protocol").or_else(|| obj.get("proto")), 16).to_ascii_lowercase();
        let sport = obj.get("src_port").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64;
        let dport = obj.get("dst_port").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64;
        let b_in = obj.get("bytes_in").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64;
        let b_out = obj.get("bytes_out").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64;
        let dur = obj.get("flow_duration_ms").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let flags = clean_json_str(obj.get("tcp_flags"), 16);
        let sp_b = if sport == 0 {
            "zero"
        } else if sport < 1024 {
            "wellknown"
        } else if sport < 49152 {
            "reg"
        } else {
            "eph"
        };
        let dur_b = if dur <= 1.0 {
            "instant"
        } else if dur < 100.0 {
            "short"
        } else if dur < 5000.0 {
            "med"
        } else {
            "long"
        };
        let tot = b_in + b_out;
        let size_b = if tot == 0 {
            "zero"
        } else if tot < 128 {
            "tiny"
        } else if tot < 1024 {
            "small"
        } else if tot < 16384 {
            "med"
        } else {
            "large"
        };
        let dir_b = if b_out > 0 && b_in == 0 {
            "out_only"
        } else if b_in > 0 && b_out == 0 {
            "in_only"
        } else if (b_in - b_out).abs() <= 64.max(tot / 4) {
            "sym"
        } else if b_out > b_in {
            "out_heavy"
        } else {
            "in_heavy"
        };
        let mut parts = vec!["op=netflow".to_string()];
        let utype = clean_json_str(obj.get("unit_type"), 24);
        if !utype.is_empty() {
            parts.push(format!("scope={}", utype));
        }
        if let Some(fan) = obj.get("distinct_dst").and_then(|v| v.as_i64()) {
            parts.push(format!("fanout={}", fan));
        }
        if let Some(uf) = obj.get("unit_flows").and_then(|v| v.as_i64()) {
            parts.push(format!("uflows={}", uf));
        }
        if let Some(pd) = obj.get("distinct_dports").and_then(|v| v.as_i64()) {
            parts.push(format!("pdiv={}", pd));
        }
        parts.push(format!("proto={}", if proto.is_empty() { "unk" } else { &proto }));
        parts.push(format!("sp={}", sp_b));
        parts.push(format!("dp={}", dport));
        parts.push(format!("flags={}", if flags.is_empty() { "none" } else { &flags }));
        parts.push(format!("size={}", size_b));
        parts.push(format!("dir={}", dir_b));
        parts.push(format!("bin={}", b_in));
        parts.push(format!("bout={}", b_out));
        if let Some(pin) = obj.get("pkts_in").and_then(|v| v.as_f64()) {
            parts.push(format!("pin={}", pin as i64));
        }
        if let Some(pout) = obj.get("pkts_out").and_then(|v| v.as_f64()) {
            parts.push(format!("pout={}", pout as i64));
        }
        parts.push(format!("dur={}", dur_b));
        return Some(parts.join(" "));
    }

    // 6. Sysmon / Linux host process JSON (Image / CommandLine / ParentImage / Target*)
    if ["Image", "CommandLine", "ParentImage", "TargetImage", "TargetFilename", "TargetObject", "QueryName"]
        .iter()
        .any(|k| obj.contains_key(*k))
    {
        let eid = clean_json_str(obj.get("EventID").or_else(|| obj.get("event_id")), 16);
        let op = if obj.contains_key("QueryName") {
            "dns_query"
        } else if obj.contains_key("TargetObject") {
            "registry_set"
        } else if obj.contains_key("TargetFilename") && !obj.contains_key("CommandLine") {
            "file_create"
        } else {
            "process_exec"
        };
        let user = clean_json_str(obj.get("User").or_else(|| obj.get("SubjectUserName")), 64);
        let bin = clean_json_str(
            obj.get("Image").or_else(|| obj.get("SourceImage")).or_else(|| obj.get("NewProcessName")),
            140,
        );
        let cmd = clean_json_str(obj.get("CommandLine"), 280);
        let parent = clean_json_str(obj.get("ParentImage").or_else(|| obj.get("ParentProcessName")), 120);
        let target = clean_json_str(
            obj.get("TargetImage")
                .or_else(|| obj.get("TargetFilename"))
                .or_else(|| obj.get("TargetObject"))
                .or_else(|| obj.get("QueryName")),
            160,
        );
        let mut parts = vec![format!("op={}", op)];
        if !eid.is_empty() {
            parts.push(format!("eid={}", eid));
        }
        if !user.is_empty() {
            parts.push(format!("user={}", user));
        }
        if !bin.is_empty() {
            parts.push(format!("bin={}", bin));
        }
        if !cmd.is_empty() {
            parts.push(format!("cmd={}", cmd));
        }
        if !parent.is_empty() {
            parts.push(format!("parent={}", parent));
        }
        if !target.is_empty() {
            parts.push(format!("target={}", target));
        }
        return Some(parts.join(" "));
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sql_guard::head_tail_utf8;

    #[test]
    fn utf8_truncation_never_panics_on_multibyte_boundaries() {
        // Multi-byte chars (2-byte 'é', 3-byte '中', 4-byte '🥷') straddling bytes 80, 1024, and 4096
        for (ch, width) in [("é", 2usize), ("中", 3usize), ("🥷", 4usize)] {
            for limit in [80usize, 1024usize, 4096usize] {
                for offset in 0..width {
                    let prefix_len = limit.saturating_sub(offset);
                    let s = format!("{}{}{}tail_payload", "a".repeat(prefix_len), ch, "b".repeat(64));
                    let t = truncate_utf8(&s, limit);
                    assert!(t.len() <= limit);
                    assert!(std::str::from_utf8(t.as_bytes()).is_ok());

                    let ht = head_tail_utf8(&s, limit);
                    assert!(ht.len() <= limit);
                    assert!(std::str::from_utf8(ht.as_bytes()).is_ok());
                }
            }
        }
        // Padding past 4096 bytes must still preserve trailing SQLi payload in head_tail_utf8
        let padded = format!("{}' UNION SELECT password FROM users--", "A".repeat(5000));
        let ht = head_tail_utf8(&padded, 4096);
        assert!(ht.contains("UNION SELECT password FROM users--"));

        // Target extraction with multi-byte path straddling byte 80 must not panic
        let det = CompiledDetectors::new();
        let path_mb = format!("method=GET path=/{}🥷rest", "a".repeat(78));
        let tgt = det.extract_target(&path_mb, "http_waf", None);
        assert!(tgt.starts_with("route:/"));
    }

    #[test]
    fn cmdi_query_params_allowed_and_sensitive_dotfiles_blocked() {
        let det = CompiledDetectors::new();

        // Ordinary URL query params (&id=, &cat=, &sh=, &dir=) must NEVER trigger CMDi auto-block
        for benign in [
            "GET /product?colour=red&id=42 HTTP/1.1",
            "GET /shop?sort=asc&cat=books&page=2 HTTP/1.1",
            "GET /search?x=1&sh=true&nc=0 HTTP/1.1",
            "GET /files?view=grid&dir=asc HTTP/1.1",
        ] {
            let canon = det.canonicalize(benign);
            let (_, hit, ev, _) = det.check_syntax(benign, &canon, "http_waf", false);
            assert!(!hit, "False positive on benign URL `{}`: {}", benign, ev);
        }

        // Real CMDi chains and sensitive secret dotfiles must trigger auto-block
        for attack in [
            "GET /ping?host=127.0.0.1;id HTTP/1.1",
            "GET /ping?host=127.0.0.1&&whoami HTTP/1.1",
            "GET /ping?host=127.0.0.1|cat+/etc/passwd HTTP/1.1",
            "GET /ping?host=$(id) HTTP/1.1",
            "GET /.env HTTP/1.1",
            "GET /.env.production HTTP/1.1",
            "GET /.git/config HTTP/1.1",
            "GET /.aws/credentials HTTP/1.1",
            "GET /wp-config.php.bak HTTP/1.1",
        ] {
            let canon = det.canonicalize(attack);
            let (_, hit, _, _) = det.check_syntax(attack, &canon, "http_waf", false);
            assert!(hit, "Missed attack URL: {}", attack);
        }
    }

    #[test]
    fn canonicalize_json_and_http_parity_with_python() {
        let det = CompiledDetectors::new();

        let host_json = r#"{"Image":"/bin/bash","CommandLine":"echo -n \"Hello World\""}"#;
        let c_host = det.canonicalize(host_json);
        assert!(c_host.starts_with("op=process_exec bin=/bin/bash cmd=echo -n"), "got: {}", c_host);
        assert_eq!(det.detect_surface(&c_host, "auto"), "host_ebpf");

        let ct_json = r#"{"eventSource":"cloudtrail.amazonaws.com","eventName":"DeleteTrail","userIdentity":{"type":"IAMUser","userName":"mallory"},"sourceIPAddress":"198.51.100.1"}"#;
        let c_ct = det.canonicalize(ct_json);
        assert!(c_ct.starts_with("op=cloudtrail:DeleteTrail status=Success"), "got: {}", c_ct);
        assert_eq!(det.detect_surface(&c_ct, "auto"), "cloud_iam");
        assert!(det.cloud_tamper_re.is_match(&c_ct));

        let nf_json = r#"{"protocol":"tcp","src_port":51234,"dst_port":443,"bytes_in":1200,"bytes_out":400,"tcp_flags":"PA","flow_duration_ms":120}"#;
        let c_nf = det.canonicalize(nf_json);
        assert!(c_nf.starts_with("op=netflow proto=tcp sp=eph dp=443"), "got: {}", c_nf);

        let http_noisy = "GET /assets/logo.png HTTP/1.1\nHost: shop.example.com\nAccept: image/png\nSec-Fetch-Dest: image\nCookie: sessionid=abc123; _ga=GA1.2.3\nReferer: https://shop.example.com/\nUser-Agent: Mozilla/5.0";
        let c_http = det.canonicalize(http_noisy);
        assert!(!c_http.contains("Sec-Fetch-Dest"), "got: {}", c_http);
        assert!(!c_http.contains("sessionid="), "got: {}", c_http);
        assert!(!c_http.contains("Host:"), "got: {}", c_http);
    }
}

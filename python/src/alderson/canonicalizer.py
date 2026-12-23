"""Multi-format security log normalizer and PII/secret redactor."""


from __future__ import annotations

import html
import json
import posixpath
import re
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Any

# Sysmon EventID -> unified host operation names
_SYSMON_EID_OP: dict[str, str] = {
    "1": "process_exec",
    "2": "file_time_change",
    "3": "net_connect",
    "5": "process_exit",
    "6": "driver_load",
    "7": "image_load",
    "8": "create_remote_thread",
    "9": "raw_access_read",
    "10": "process_access",
    "11": "file_create",
    "12": "registry_op",
    "13": "registry_set",
    "14": "registry_rename",
    "15": "file_stream_create",
    "17": "pipe_create",
    "18": "pipe_connect",
    "19": "wmi_event",
    "20": "wmi_event",
    "21": "wmi_event",
    "22": "dns_query",
    "23": "file_delete",
    "25": "process_tamper",
    "26": "file_delete",
    "4103": "powershell_exec",
    "4104": "powershell_script",
    "4624": "logon",
    "4625": "logon_fail",
    "4688": "process_exec",
    "4697": "service_install",
    "4698": "scheduled_task",
    "4720": "user_create",
    "4732": "group_add",
}

# Standard zero-signal HTTP headers stripped during canonicalization (attack-bearing headers kept!)
_HTTP_BOILERPLATE_HEADERS = frozenset(
    {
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
    }
)

# Generic JSON keys that carry almost zero threat signal and inflate token counts heavily
_JSON_DROP_KEYS = frozenset(
    {
        "exec_id",
        "parent_exec_id",
        "node_labels",
        "pod_labels",
        "annotations",
        "managedfields",
        "uid",
        "uid_alt",
        "eventid",
        "requestid",
        "sharedeventid",
        "eventversion",
        "eventcategory",
        "recipientaccountid",
        "tlsdetails",
        "observables",
        "profiles",
        "time",
        "time_dt",
        "timestamp",
        "start_time",
        "created_time_dt",
        "utctime",
        "eventtime",
        "auditid",
        "stage",
        "stagetimestamp",
        "requestreceivedtimestamp",
        "hashes",
        "sha256",
        "md5",
        "imphash",
        "processguid",
        "parentprocessguid",
        "logonguid",
        "sourceprocessguid",
        "targetprocessguid",
        "docker",
        "auid",
        "tid",
        "in_init_tree",
        "asl_version",
        "version",
        "severity_id",
        "category_uid",
        "class_uid",
        "activity_id",
        "type_uid",
    }
)

_HTTP_START_RE = re.compile(r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE|CONNECT)\s+(.+?)(?:\s+HTTP/\d\.\d)?$", re.I)
_BARE_URL_RE = re.compile(r"^https?://\S+$", re.I)
_ENCODED_AUTH_BLOB_RE = re.compile(r"Encoded authorization failure message:\s*[A-Za-z0-9_\-+/=]{40,}\S*", re.I)
_HEX_HASH_RE = re.compile(r"(?:(?<=_)|(?<=\b))(?:sha256:)?[0-9a-fA-F]{32,128}\b")
_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_AUDITD_PREFIX_RE = re.compile(r"msg=audit\([0-9.:]+\):\s*")
_AUDITD_KV_RE = re.compile(r'([A-Za-z0-9_]+)=("(?:[^"\\]|\\.)*"|\S+)')
_SYSLOG_TS_RE = re.compile(r"^(?:[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+")
_ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b")
_WHITESPACE_RE = re.compile(r"\s+")

# Universal PCI-DSS / OWASP / GDPR syntax-safe PII & secret scrubbing patterns:
# Redacts raw credentials, tokens, SSNs, and Luhn-valid payment cards ONLY when the value
# contains zero exploit/injection metacharacters (preserving 100% of SQLi/XSS/CMDi/SSTI/LFI payloads!).
_SENSITIVE_FIELD_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "pwd2",
        "pass",
        "pass2",
        "passphrase",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "private_key",
        "credit_card",
        "card_number",
        "cardnumber",
        "cc_num",
        "ccnum",
        "pan",
        "cvv",
        "cvc",
        "ssn",
        "social_security",
        "iban",
        "pin",
    }
)
_EXPLOIT_META_RE = re.compile(
    r"""(?i)(?:['"`<>|;$\\{}\[\]()]|\.\.|%00|<nul>|<crlf>|<bad_utf8>|--|/\*|\*/|\b(?:select|union|drop|insert|update|delete|exec|script|javascript|onload|onerror|jndi|ldap|etc/passwd)\b)"""
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA)[0-9A-Z]{16}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_PAN_CANDIDATE_RE = re.compile(r"(?<!\d)(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6(?:011|5\d{2}))(?:[ -]?\d{4}){2,3}(?!\d)")
_KV_SECRET_FORM_RE = re.compile(
    r"(?i)(^|[&?\s,;])("
    + "|".join(sorted(_SENSITIVE_FIELD_KEYS, key=len, reverse=True))
    + r")=([^&\r\n]*)"
)
_JSON_SECRET_VAL_RE = re.compile(
    r'(?i)"('
    + "|".join(sorted(_SENSITIVE_FIELD_KEYS, key=len, reverse=True))
    + r')"\s*:\s*"([^"\r\n]*)"'
)


def _is_luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    alt = False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return (total % 10) == 0


def _is_syntax_safe_secret_value(val: str) -> bool:
    """Return True iff `val` carries zero injection/traversal/template metacharacters."""
    v = val.strip()
    if not v or len(v) > 256:
        return False
    if _EXPLOIT_META_RE.search(v):
        return False
    return True


def _scrub_syntax_safe_pii(text: str) -> str:
    """Scrub syntax-safe credentials, JWTs, AWS keys, SSNs, and Luhn-valid payment cards.

    Preserves ANY value containing SQLi, XSS, CMDi, LFI, SSTI/JNDI, or CRLF syntax verbatim so
    zero exploit recall is lost while keeping raw secrets/PII out of tokens, logs, and snapshots.
    """
    if not text:
        return text

    def _sub_form_kv(m: re.Match[str]) -> str:
        prefix, key, val = m.group(1), m.group(2), m.group(3)
        if not val or not _is_syntax_safe_secret_value(val):
            return m.group(0)
        kl = key.lower()
        tag = "REDACTED_CC" if kl in {"credit_card", "card_number", "cardnumber", "cc_num", "ccnum", "pan", "cvv", "cvc"} else ("REDACTED_SSN" if kl in {"ssn", "social_security"} else "REDACTED_SECRET")
        return f"{prefix}{key}={tag}"

    def _sub_json_kv(m: re.Match[str]) -> str:
        key, val = m.group(1), m.group(2)
        if not val or not _is_syntax_safe_secret_value(val):
            return m.group(0)
        kl = key.lower()
        tag = "REDACTED_CC" if kl in {"credit_card", "card_number", "cardnumber", "cc_num", "ccnum", "pan", "cvv", "cvc"} else ("REDACTED_SSN" if kl in {"ssn", "social_security"} else "REDACTED_SECRET")
        return f'"{key}":"{tag}"'

    def _sub_pan(m: re.Match[str]) -> str:
        raw = m.group(0)
        digits = re.sub(r"[ -]", "", raw)
        return "REDACTED_CC" if _is_luhn_valid(digits) else raw

    out = _KV_SECRET_FORM_RE.sub(_sub_form_kv, text)
    out = _JSON_SECRET_VAL_RE.sub(_sub_json_kv, out)
    out = _JWT_RE.sub("REDACTED_JWT", out)
    out = _AWS_KEY_RE.sub("REDACTED_SECRET", out)
    out = _SSN_RE.sub("REDACTED_SSN", out)
    out = _PAN_CANDIDATE_RE.sub(_sub_pan, out)
    return out


def _scrub_secret_header_value(header_name_low: str, hv: str) -> str:
    """Scrub syntax-safe Authorization / API-key header tokens while preserving injected header payloads."""
    if header_name_low == "authorization":
        parts = hv.split(None, 1)
        if len(parts) == 2:
            scheme, cred = parts[0], parts[1].strip()
            if scheme.lower() in {"bearer", "basic", "token", "apikey"} and _is_syntax_safe_secret_value(cred):
                tag = "REDACTED_JWT" if _JWT_RE.fullmatch(cred) else "REDACTED_SECRET"
                return f"{scheme} {tag}"
        return hv
    if header_name_low in {"x-api-key", "api-key", "x-auth-token", "x-access-token"}:
        if _is_syntax_safe_secret_value(hv):
            return "REDACTED_SECRET"
    return hv


def _clean_val(val: Any, max_len: int = 240) -> str:
    if val is None:
        return ""
    s = str(val).strip()
    if not s or s in {"-", "null", "None", "{}", "[]", "no level"}:
        return ""
    s = _ENCODED_AUTH_BLOB_RE.sub("encoded_auth_err=<redacted>", s)
    s = _HEX_HASH_RE.sub("<hash>", s)
    s = _WHITESPACE_RE.sub(" ", s)
    if len(s) > max_len:
        s = s[:max_len] + "..."
    return s


def _short_ua(ua: str) -> str:
    ua = _clean_val(ua, max_len=120)
    if not ua:
        return ""
    # Strip verbose aws-cli SDK metadata tags (`md/awscrt#... ua/2.0 os/...`) while keeping command + client
    if "md/" in ua:
        parts = ua.split()
        kept = [p for p in parts if not p.startswith(("md/awscrt", "md/arch", "md/pyimpl", "md/installer", "md/prompt", "cfg/", "ua/", "os/", "lang/"))]
        ua = " ".join(kept)
    return ua[:100]


def _short_service(svc: str) -> str:
    svc = str(svc or "").strip()
    if svc.endswith(".amazonaws.com"):
        return svc[: -len(".amazonaws.com")]
    return svc


def _short_image(img: str) -> str:
    img = str(img or "").strip()
    if "@sha256:" in img:
        img = img.split("@sha256:", 1)[0]
    for prefix in ("docker.io/library/", "docker.io/", "registry.k8s.io/"):
        if img.startswith(prefix):
            img = img[len(prefix) :]
    return img


def _flatten_compact_json(obj: Any, prefix: str = "", max_items: int = 12, out: list[str] | None = None) -> list[str]:
    if out is None:
        out = []
    if len(out) >= max_items:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            if len(out) >= max_items:
                break
            kl = k.lower()
            if kl in _JSON_DROP_KEYS:
                continue
            key = f"{prefix}.{k}" if prefix else k
            if isinstance(v, (dict, list)):
                _flatten_compact_json(v, key, max_items=max_items, out=out)
            else:
                cv = _clean_val(v, max_len=140)
                if cv:
                    if kl in _SENSITIVE_FIELD_KEYS and _is_syntax_safe_secret_value(cv):
                        cv = "REDACTED_CC" if kl in {"credit_card", "card_number", "cardnumber", "cc_num", "ccnum", "pan", "cvv", "cvc"} else ("REDACTED_SSN" if kl in {"ssn", "social_security"} else "REDACTED_SECRET")
                    else:
                        cv = _scrub_syntax_safe_pii(cv)
                    out.append(f"{key}={cv}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj[:3]):
            if len(out) >= max_items:
                break
            if isinstance(item, (dict, list)):
                _flatten_compact_json(item, prefix, max_items=max_items, out=out)
            else:
                cv = _clean_val(item, max_len=100)
                if cv:
                    out.append(f"{prefix}={cv}" if prefix else cv)
    else:
        cv = _clean_val(obj, max_len=140)
        if cv:
            out.append(f"{prefix}={cv}" if prefix else cv)
    return out


def _canonicalize_ocsf_cloud(obj: dict[str, Any]) -> str:
    api = obj.get("api") or {}
    svc = _short_service((api.get("service") or {}).get("name", ""))
    op = _clean_val(api.get("operation") or obj.get("activity_name") or obj.get("type_name"), max_len=80)
    full_op = f"{svc}:{op}" if svc and op and ":" not in op else (op or svc)

    resp = api.get("response") or {}
    err = _clean_val(resp.get("error"), max_len=64)
    msg = _clean_val(resp.get("message"), max_len=180)
    status = _clean_val(obj.get("status"), max_len=32) or ("Failure" if err else "Success")

    actor = obj.get("actor") or {}
    user = actor.get("user") or {}
    utype = _clean_val(user.get("type"), max_len=32)
    uname = _clean_val(user.get("name") or user.get("uid"), max_len=80)
    actor_str = f"{utype}/{uname}" if utype and uname else (uname or utype)
    mfa = "1" if (actor.get("session") or {}).get("is_mfa") or obj.get("is_mfa") else "0"

    ip = _clean_val((obj.get("src_endpoint") or {}).get("ip"), max_len=48)
    ua = _short_ua((obj.get("http_request") or {}).get("user_agent", ""))

    req_raw = (api.get("request") or {}).get("data")
    req_str = ""
    if req_raw:
        if isinstance(req_raw, str) and req_raw.lstrip().startswith("{"):
            try:
                req_str = " ".join(_flatten_compact_json(json.loads(req_raw), max_items=8))
            except Exception:
                req_str = _clean_val(req_raw, max_len=180)
        elif isinstance(req_raw, (dict, list)):
            req_str = " ".join(_flatten_compact_json(req_raw, max_items=8))
        else:
            req_str = _clean_val(req_raw, max_len=180)

    fields = [
        f"op={full_op}" if full_op else "op=cloud_api",
        f"status={status}" if status else "",
        f"err={err}" if err else "",
        f"actor={actor_str}" if actor_str else "",
        f"mfa={mfa}",
        f"ip={ip}" if ip else "",
        f"ua={ua}" if ua else "",
        f"req={req_str}" if req_str else "",
        f"msg={msg}" if msg else "",
    ]
    return " ".join(f for f in fields if f)


def _canonicalize_aws_cloudtrail(obj: dict[str, Any]) -> str:
    svc = _short_service(obj.get("eventSource", ""))
    op = _clean_val(obj.get("eventName"), max_len=80)
    full_op = f"{svc}:{op}" if svc and op else (op or svc)

    err = _clean_val(obj.get("errorCode"), max_len=64)
    msg = _clean_val(obj.get("errorMessage"), max_len=180)
    status = "Failure" if err else "Success"

    uid = obj.get("userIdentity") or {}
    utype = _clean_val(uid.get("type"), max_len=32)
    uname = _clean_val(uid.get("userName") or uid.get("arn") or uid.get("principalId"), max_len=96)
    if uname and "arn:aws:" in uname:
        uname = uname.split(":", 5)[-1]
    actor_str = f"{utype}/{uname}" if utype and uname else (uname or utype)

    sess_attrs = ((uid.get("sessionContext") or {}).get("attributes") or {})
    mfa = "1" if str(sess_attrs.get("mfaAuthenticated", "")).lower() == "true" else "0"
    ip = _clean_val(obj.get("sourceIPAddress"), max_len=48)
    ua = _short_ua(obj.get("userAgent", ""))

    req_params = obj.get("requestParameters")
    req_str = " ".join(_flatten_compact_json(req_params, max_items=8)) if req_params else ""

    fields = [
        f"op={full_op}" if full_op else "op=cloud_api",
        f"status={status}",
        f"err={err}" if err else "",
        f"actor={actor_str}" if actor_str else "",
        f"mfa={mfa}",
        f"ip={ip}" if ip else "",
        f"ua={ua}" if ua else "",
        f"req={req_str}" if req_str else "",
        f"msg={msg}" if msg else "",
    ]
    return " ".join(f for f in fields if f)


def _canonicalize_k8s_audit(obj: dict[str, Any]) -> str:
    verb = _clean_val(obj.get("verb"), max_len=32)
    ref = obj.get("objectRef") or {}
    resource = _clean_val(ref.get("resource"), max_len=48)
    subres = _clean_val(ref.get("subresource"), max_len=32)
    res_full = f"{resource}/{subres}" if subres else resource
    op = f"{verb}:{res_full}" if verb and res_full else (verb or res_full)
    ns = _clean_val(ref.get("namespace"), max_len=48)
    name = _clean_val(ref.get("name"), max_len=64)

    resp = obj.get("responseStatus") or {}
    code = _clean_val(resp.get("code"), max_len=16)
    rstatus = _clean_val(resp.get("status") or resp.get("reason"), max_len=32)
    status = f"{code}/{rstatus}" if code and rstatus else (code or rstatus)

    user = obj.get("user") or {}
    actor = _clean_val(user.get("username"), max_len=80)
    ips = obj.get("sourceIPs") or []
    ip = _clean_val(ips[0] if isinstance(ips, list) and ips else ips, max_len=48)
    ua = _short_ua(obj.get("userAgent", ""))
    uri = _clean_val(obj.get("requestURI"), max_len=140)

    req_obj = obj.get("requestObject")
    req_str = " ".join(_flatten_compact_json(req_obj, max_items=6)) if isinstance(req_obj, dict) else ""

    fields = [
        f"op=k8s:{op}" if op else "op=k8s",
        f"ns={ns}" if ns else "",
        f"target={name}" if name else "",
        f"status={status}" if status else "",
        f"actor={actor}" if actor else "",
        f"ip={ip}" if ip else "",
        f"ua={ua}" if ua else "",
        f"uri={uri}" if uri and not res_full else "",
        f"req={req_str}" if req_str else "",
    ]
    return " ".join(f for f in fields if f)


def _canonicalize_tetragon_ebpf(obj: dict[str, Any]) -> str:
    ev_type = ""
    payload: dict[str, Any] = obj
    for key in ("process_exec", "process_kprobe", "process_exit", "process_connect", "process_loader", "process_uprobe"):
        if key in obj and isinstance(obj[key], dict):
            ev_type = key
            payload = obj[key]
            break

    proc = payload.get("process") or {}
    parent = payload.get("parent") or {}
    pod = proc.get("pod") or {}
    ctr = pod.get("container") or {}

    uid = proc.get("uid")
    user = f"uid:{uid}" if uid is not None else _clean_val(proc.get("user"), max_len=48)
    bin_path = _clean_val(proc.get("binary"), max_len=120)
    args = _clean_val(proc.get("arguments"), max_len=280)
    cwd = _clean_val(proc.get("cwd"), max_len=80)
    pbin = _clean_val(parent.get("binary"), max_len=96)
    pod_ns = _clean_val(pod.get("namespace"), max_len=48)
    pod_name = _clean_val(pod.get("name"), max_len=64)
    pod_str = f"{pod_ns}/{pod_name}" if pod_ns and pod_name else pod_name
    img = _short_image((ctr.get("image") or {}).get("name", ""))
    fn_name = _clean_val(payload.get("function_name"), max_len=64)

    fields = [
        f"op={ev_type or 'ebpf'}",
        f"fn={fn_name}" if fn_name else "",
        f"user={user}" if user else "",
        f"bin={bin_path}" if bin_path else "",
        f"cmd={args}" if args else "",
        f"cwd={cwd}" if cwd and cwd != "/" else "",
        f"parent={pbin}" if pbin else "",
        f"pod={pod_str}" if pod_str else "",
        f"img={img}" if img else "",
    ]
    return " ".join(f for f in fields if f)


def _summarize_calltrace(trace: str) -> str:
    """Collapse 20-frame DLL offset stack traces into at most 2 non-boilerplate module names."""
    if not trace:
        return ""
    seen: list[str] = []
    for frame in trace.split("|"):
        mod = frame.split("+", 1)[0].replace("\\", "/").rsplit("/", 1)[-1]
        if mod.lower() in {"ntdll.dll", "kernelbase.dll", "kernel32.dll", "ucrtbase.dll", ""}:
            continue
        if mod not in seen:
            seen.append(mod)
        if len(seen) >= 2:
            break
    return ",".join(seen)


def _canonicalize_sysmon_xml(line: str) -> str:
    try:
        # Strip default XML namespace for fast ElementTree lookup
        clean_xml = re.sub(r'\s+xmlns=(?:"[^"]*"|\'[^\']*\')', "", line, count=1)
        root = ET.fromstring(clean_xml)
    except Exception:
        return _clean_val(line, max_len=360)

    eid = ""
    eid_el = root.find("./System/EventID")
    if eid_el is not None and eid_el.text:
        eid = eid_el.text.strip()
    op = _SYSMON_EID_OP.get(eid, f"eid_{eid}" if eid else "sysmon")

    data: dict[str, str] = {}
    for el in root.findall("./EventData/Data"):
        name = el.attrib.get("Name", "")
        val = (el.text or "").strip()
        if name and val and val != "-":
            data[name] = val

    user = _clean_val(data.get("User") or data.get("SourceUser") or data.get("SubjectUserName"), max_len=64)
    img = _clean_val(data.get("Image") or data.get("SourceImage") or data.get("NewProcessName"), max_len=140)
    cmd = _clean_val(data.get("CommandLine") or data.get("ScriptBlockText") or data.get("Payload"), max_len=480)
    cwd = _clean_val(data.get("CurrentDirectory") or data.get("Path"), max_len=80)
    parent = _clean_val(data.get("ParentImage") or data.get("ParentProcessName"), max_len=120)
    pcmd = _clean_val(data.get("ParentCommandLine"), max_len=180)
    target = _clean_val(
        data.get("TargetImage") or data.get("TargetFilename") or data.get("TargetObject") or data.get("QueryName") or data.get("TargetUserName"),
        max_len=160,
    )
    details = _clean_val(data.get("Details") or data.get("PipeName") or data.get("ServiceName"), max_len=180)
    access = _clean_val(data.get("GrantedAccess"), max_len=24)
    dst_ip = _clean_val(data.get("DestinationIp") or data.get("DestinationHostname") or data.get("IpAddress"), max_len=64)
    dst_port = _clean_val(data.get("DestinationPort"), max_len=16)
    dst = f"{dst_ip}:{dst_port}" if dst_ip and dst_port else dst_ip
    trace = _summarize_calltrace(data.get("CallTrace", ""))

    fields = [
        f"op={op}",
        f"eid={eid}" if eid else "",
        f"user={user}" if user else "",
        f"bin={img}" if img else "",
        f"cmd={cmd}" if cmd else "",
        f"cwd={cwd}" if cwd and cwd.lower() not in {"c:\\windows\\system32\\", "/"} else "",
        f"parent={parent}" if parent else "",
        f"pcmd={pcmd}" if pcmd and pcmd != parent else "",
        f"target={target}" if target else "",
        f"details={details}" if details else "",
        f"access={access}" if access else "",
        f"dst={dst}" if dst else "",
        f"trace={trace}" if trace else "",
    ]
    # Fallback: preserve any remaining informative EventData fields if primary slots were empty
    if not any((img, cmd, target, details)):
        skip = {"RuleName", "UtcTime", "ProcessGuid", "ProcessId", "LogonGuid", "LogonId", "Hashes", "MessageNumber", "MessageTotal", "ScriptBlockId"}
        extras = [f"{k}={_clean_val(v, 140)}" for k, v in data.items() if k not in skip and _clean_val(v, 140)]
        fields.extend(extras[:6])
    return " ".join(f for f in fields if f)


_TRACEE_ALERT_PROBES = (
    "stdio_over_socket",
    "illegitimate_shell",
    "mem_prot_alert",
    "dynamic_code_loading",
    "dropped_executable",
    "k8s_api_connection",
    "ld_preload",
)


def _canonicalize_ocsf_process(obj: dict[str, Any]) -> str:
    """Canonicalize OCSF System/Endpoint classes (class_uid 1000-1999, e.g. Cisco EVM 1007 Process Activity)."""
    act = _clean_val(obj.get("activity_name") or obj.get("type_name"), max_len=48).lower()
    op = "process_exec"
    if "file" in act:
        op = "file_op"
    elif "reg" in act:
        op = "registry_op"
    elif "module" in act or "load" in act:
        op = "image_load"

    proc = obj.get("process") or {}
    actor = obj.get("actor") or {}
    aproc = actor.get("process") or {}
    user = _clean_val((actor.get("user") or {}).get("name") or (proc.get("user") or {}).get("name"), max_len=64)

    pfile = proc.get("file") or {}
    bin_path = _clean_val(pfile.get("path") or proc.get("path") or proc.get("name"), max_len=140)
    cmd = _clean_val(proc.get("cmd_line"), max_len=300)

    anc = aproc.get("ancestry") or []
    first_anc = anc[0] if isinstance(anc, list) and anc and isinstance(anc[0], dict) else {}
    parent = _clean_val(aproc.get("path") or (aproc.get("file") or {}).get("path") or first_anc.get("path"), max_len=120)
    pcmd = _clean_val(aproc.get("cmd_line") or first_anc.get("cmd_line"), max_len=200)

    tfile = (obj.get("file") or {}).get("path") or (obj.get("target") or {}).get("path") or ""
    target = _clean_val(tfile, max_len=160)

    fields = [
        f"op={op}",
        f"user={user}" if user else "",
        f"bin={bin_path}" if bin_path else "",
        f"cmd={cmd}" if cmd else "",
        f"parent={parent}" if parent else "",
        f"pcmd={pcmd}" if pcmd and pcmd != parent else "",
        f"target={target}" if target else "",
    ]
    out = " ".join(f for f in fields if f)
    if out == f"op={op}":
        flat = _flatten_compact_json(obj, max_items=12)
        return f"op={op} " + " ".join(flat)
    return out


def _canonicalize_tracee_ebpf_window(obj: dict[str, Any]) -> str:
    """Compact Tracee eBPF 5s K8s syscall aggregation window with scale/ratio/alert behavioral cues."""
    ns = _clean_val(obj.get("pod_namespace"), max_len=48)
    total_i = int(float(obj.get("total_syscalls", 0) or 0))
    uniq_i = int(float(obj.get("unique_syscalls", 0) or 0))
    ent_f = float(obj.get("entropy", 0.0) or 0.0)
    pids_i = int(float(obj.get("n_unique_pids", 0) or 0))
    ctrs_i = int(float(obj.get("n_unique_containers", 1) or 1))

    non_zero: list[tuple[str, int]] = []
    alerts: list[str] = []
    for k, v in obj.items():
        if k.startswith("count_"):
            try:
                iv = int(float(v))
            except Exception:
                iv = 0
            if iv > 0:
                sname = k[6:]
                non_zero.append((sname, iv))
                if sname in _TRACEE_ALERT_PROBES:
                    alerts.append(sname)

    # Sort syscalls descending by count so dominant + security-relevant signals sit first
    non_zero.sort(key=lambda kv: kv[1], reverse=True)
    if total_i < 20:
        rate = "tiny"
    elif total_i < 150:
        rate = "low"
    elif total_i < 800:
        rate = "med"
    elif total_i < 5000:
        rate = "high"
    else:
        rate = "burst"

    if ent_f < 0.05:
        ent_b = "zero"
    elif ent_f < 0.5:
        ent_b = "low"
    elif ent_f < 1.5:
        ent_b = "med"
    else:
        ent_b = "high"

    top_str = ""
    dist_str = ""
    if non_zero and total_i > 0:
        t_name, t_cnt = non_zero[0]
        pct_bucket = int(round((100.0 * t_cnt / total_i) / 10.0) * 10)
        top_str = f"{t_name}:{pct_bucket}p"
        # Scale-invariant top-5 syscall percentage profile (robust across seasonal vs flat cluster load shifts)
        dist_parts = []
        for s_name, s_cnt in non_zero[:5]:
            sp = max(1, int(round(100.0 * s_cnt / total_i)))
            dist_parts.append(f"{s_name}:{sp}p")
        dist_str = ",".join(dist_parts)

    s_map = dict(non_zero)
    flags: list[str] = []
    if s_map.get("execve", 0) > 0:
        flags.append("exec")
    if s_map.get("socket", 0) > 0 or s_map.get("connect", 0) > 0:
        flags.append("net")
    if s_map.get("dup2", 0) > 0 or s_map.get("pipe", 0) > 0:
        flags.append("io_redir")
    if s_map.get("setuid", 0) > 0 or s_map.get("capset", 0) > 0 or s_map.get("chmod", 0) > 0:
        flags.append("priv")
    if s_map.get("mprotect", 0) > 0 or s_map.get("mmap", 0) >= 200:
        flags.append("mem_heavy")

    fields = [
        "op=ebpf_window",
        f"ns={ns}" if ns else "",
        f"rate={rate}",
        f"total={total_i}",
        f"uniq={uniq_i}",
        f"ent={ent_f:.2f}",
        f"ent_b={ent_b}",
        f"pids={pids_i}",
        f"ctrs={ctrs_i}" if ctrs_i > 1 else "",
        f"top={top_str}" if top_str else "",
        f"dist={dist_str}" if dist_str else "",
        f"flags={','.join(flags)}" if flags else "",
        f"alerts={','.join(alerts)}" if alerts else "alerts=none",
        f"syscalls={','.join(f'{k}:{v}' for k, v in non_zero)}" if non_zero else "syscalls=none",
    ]
    return " ".join(f for f in fields if f)


def _canonicalize_netflow(obj: dict[str, Any]) -> str:
    proto = _clean_val(obj.get("protocol") or obj.get("proto"), max_len=16).lower() or "unk"
    sport = int(float(obj.get("src_port", 0) or 0))
    dport = int(float(obj.get("dst_port", 0) or 0))
    b_in = int(float(obj.get("bytes_in", 0) or 0))
    b_out = int(float(obj.get("bytes_out", 0) or 0))
    p_in = obj.get("pkts_in")
    p_out = obj.get("pkts_out")
    flags = _clean_val(obj.get("tcp_flags"), max_len=16) or "none"
    dur = float(obj.get("flow_duration_ms", 0.0) or 0.0)

    # Bucket ephemeral source ports and flow duration/size ranges
    sp_b = "wellknown" if 0 < sport < 1024 else ("reg" if sport < 49152 else "eph")
    if sport == 0:
        sp_b = "zero"
    dur_b = "instant" if dur <= 1.0 else ("short" if dur < 100.0 else ("med" if dur < 5000.0 else "long"))
    tot_b = b_in + b_out
    size_b = "zero" if tot_b == 0 else ("tiny" if tot_b < 128 else ("small" if tot_b < 1024 else ("med" if tot_b < 16384 else "large")))
    dir_b = "out_only" if (b_out > 0 and b_in == 0) else ("in_only" if (b_in > 0 and b_out == 0) else ("sym" if abs(b_in - b_out) <= max(64, 0.25 * tot_b) else ("out_heavy" if b_out > b_in else "in_heavy")))

    # Optional anonymous unit-level behavioral context (host fanout / flow count — zero raw IP addresses!)
    utype = _clean_val(obj.get("unit_type"), max_len=24)
    fanout = obj.get("distinct_dst")
    uflows = obj.get("unit_flows")
    pdiv = obj.get("distinct_dports")

    fields = [
        "op=netflow",
        f"scope={utype}" if utype else "",
        f"fanout={int(fanout)}" if fanout is not None else "",
        f"uflows={int(uflows)}" if uflows is not None else "",
        f"pdiv={int(pdiv)}" if pdiv is not None else "",
        f"proto={proto}",
        f"sp={sp_b}",
        f"dp={dport}",
        f"flags={flags}",
        f"size={size_b}",
        f"dir={dir_b}",
        f"bin={b_in}",
        f"bout={b_out}",
        f"pin={int(float(p_in))}" if p_in not in (None, "", "None") else "",
        f"pout={int(float(p_out))}" if p_out not in (None, "", "None") else "",
        f"dur={dur_b}",
    ]
    return " ".join(f for f in fields if f)


def _canonicalize_w3c_http_json(obj: dict[str, Any]) -> str:
    """Canonicalize JSON-encoded HTTP access/proxy/AppService logs into unified `method= path= query= hdr=` form."""
    props = obj.get("properties") if isinstance(obj.get("properties"), dict) else {}
    getf = lambda *keys: next((obj[k] for k in keys if obj.get(k) not in (None, "", "-")), next((props[k] for k in keys if props.get(k) not in (None, "", "-")), ""))

    method = str(getf("cs-method", "CsMethod", "method", "httpMethod", "http_method") or "GET").upper()
    uri_stem = str(getf("cs-uri-stem", "CsUriStem", "c-uri", "uri", "requestUri", "RequestUri", "path") or "/")
    uri_query = str(getf("cs-uri-query", "CsUriQuery", "query", "RequestQuery") or "")
    ua = str(getf("cs-user-agent", "c-useragent", "UserAgent", "user_agent", "userAgent") or "")
    referer = str(getf("cs-referer", "Referer", "referer") or "")
    host = str(getf("cs-host", "CsHost", "Host", "host") or "")
    status = str(getf("sc-status", "ScStatus", "status", "HttpStatus", "statusCode") or "")
    body = str(getf("cs-body", "body", "requestBody") or "")

    # RFC-1123 Host stripping, Referer origin stripping, and body-before-headers rules apply identically!
    target = uri_stem
    if uri_query and "?" not in target:
        target = f"{target}?{uri_query}"
    # Azure AppService encodes spaces as '+' in UserAgent logs
    if "+" in ua and " " not in ua and ("Mozilla/" in ua or "Chrome/" in ua):
        ua = ua.replace("+", " ")

    lines = [f"{method} {target} HTTP/1.1"]
    if host:
        lines.append(f"Host: {host}")
    if ua:
        lines.append(f"User-Agent: {ua}")
    if referer:
        lines.append(f"Referer: {referer}")
    # Preserve extra non-boilerplate request headers if present in flat JSON
    for k, v in obj.items():
        if k.lower().startswith(("x-", "authorization", "cookie", "content-type")) and v:
            lines.append(f"{k}: {v}")
    if body:
        lines.append("")
        lines.append(body)

    canon = _canonicalize_http_request("\n".join(lines))
    if status:
        return f"{canon} status={status}"
    return canon


_AZURE_OP_MAP: dict[str, str] = {
    "add service principal credentials": "iam:AddServicePrincipalCredentials",
    "update application - certificates and secrets management": "iam:AddApplicationCredentials",
    "add app role assignment to service principal": "iam:AddAppRoleAssignment",
    "consent to application": "iam:ConsentToApplication",
    "add owner to application": "iam:AddApplicationOwner",
    "add member to role": "iam:AddRoleMember",
    "list users": "iam:ListUsers",
    "list directoryroles": "iam:ListRoles",
    "list applications": "iam:ListApplications",
    "secretget": "secretsmanager:GetSecretValue",
    "secretlist": "secretsmanager:ListSecrets",
    "vaultget": "secretsmanager:DescribeSecret",
    "keyget": "kms:GetKey",
    "keylist": "kms:ListKeys",
    "getblob": "s3:GetObject",
}


def _normalize_azure_op(raw_op: str) -> str:
    low = raw_op.strip().lower()
    if low in _AZURE_OP_MAP:
        return _AZURE_OP_MAP[low]
    # Normalize ARM paths like `MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION` -> `storage:ListKeys`
    if "/" in raw_op:
        parts = [p for p in raw_op.strip("/").split("/") if p and p.lower() != "action"]
        if len(parts) >= 2:
            svc = parts[0].lower().replace("microsoft.", "")
            act = parts[-1]
            if act.lower() in {"write", "delete", "read"} and len(parts) >= 3:
                act = f"{parts[-2]}_{act}"
            return f"{svc}:{act}"
    clean = re.sub(r"[^A-Za-z0-9_]+", "", raw_op.title())
    return f"entra:{clean or 'AuditEvent'}"


def _canonicalize_azure_entra(obj: dict[str, Any]) -> str:
    """Canonicalize Microsoft Entra ID (DirectoryAudits/SignInLogs), Azure Key Vault, and Azure Activity JSON."""
    cat = str(obj.get("category") or "")
    props = obj.get("properties") if isinstance(obj.get("properties"), dict) else {}
    if cat == "AppServiceHTTPLogs" or any(k in props for k in ("CsMethod", "CsUriStem")):
        return _canonicalize_w3c_http_json(obj)

    raw_op = str(
        obj.get("operationName")
        or obj.get("properties.message")
        or props.get("message")
        or ("SignIn" if ("ResultType" in obj or "ServicePrincipalName" in obj or "userAgent" in obj) else "")
        or "AuditEvent"
    )
    full_op = _normalize_azure_op(raw_op)

    res_sig = str(obj.get("resultSignature") or obj.get("resultType") or obj.get("ResultType") or obj.get("result") or "")
    http_code = int(props.get("httpStatusCode", 0) or 0) if isinstance(props, dict) else 0
    res_low = res_sig.lower()
    is_fail = (
        res_low in {"failure", "failed", "forbidden", "unauthorized", "denied", "error"}
        or (res_sig.isdigit() and res_sig != "0")
        or http_code >= 400
    )
    status = "Failure" if is_fail else "Success"
    err = ""
    if is_fail:
        if res_low in {"forbidden", "unauthorized", "denied"} or http_code in {401, 403}:
            err = "AccessDenied"
        else:
            err = _clean_val(res_sig or str(http_code), max_len=48)

    # Extract actor across Entra DirectoryAudits, SignInLogs, Azure Activity, and Key Vault schemas
    actor_type = ""
    actor_name = ""
    init_by = obj.get("initiatedBy") if isinstance(obj.get("initiatedBy"), dict) else {}
    if isinstance(init_by.get("app"), dict):
        actor_type = "App"
        actor_name = str(init_by["app"].get("displayName") or init_by["app"].get("servicePrincipalId") or "")
    elif isinstance(init_by.get("user"), dict):
        actor_type = "User"
        actor_name = str(init_by["user"].get("userPrincipalName") or init_by["user"].get("displayName") or "")
    else:
        ident = obj.get("identity") if isinstance(obj.get("identity"), dict) else {}
        claims = ident.get("claims") or ident.get("claim") or {}
        if isinstance(claims, dict):
            idtyp = str(claims.get("idtyp") or obj.get("identity.claims.idtyp") or obj.get("identity.claim.idtyp") or "")
            appid = str(claims.get("appid") or "")
            actor_type = "App" if (idtyp.lower() == "app" or appid) else ("User" if idtyp else "")
            actor_name = appid[:12] if appid else str(claims.get("upn") or claims.get("name") or "")
        elif obj.get("identity.claims.idtyp") or obj.get("identity.claim.idtyp"):
            idtyp = str(obj.get("identity.claims.idtyp") or obj.get("identity.claim.idtyp"))
            actor_type = "App" if idtyp.lower() == "app" else idtyp.title()
        elif obj.get("ServicePrincipalName"):
            actor_type = "App"
            actor_name = str(obj.get("ServicePrincipalName"))
    actor_str = f"{actor_type}/{_clean_val(actor_name, 64)}" if (actor_type and actor_name) else (actor_type or _clean_val(actor_name, 64))

    ip = _clean_val(obj.get("callerIpAddress") or obj.get("ipAddress") or obj.get("IPAddress"), max_len=48)
    ua = _short_ua(
        str(
            obj.get("userAgent")
            or obj.get("properties.clientInfo")
            or obj.get("properties.userAgentHeader")
            or props.get("clientInfo")
            or props.get("userAgentHeader")
            or ""
        )
    )
    if not ua and isinstance(obj.get("additionalDetails"), list):
        for item in obj["additionalDetails"]:
            if isinstance(item, dict) and str(item.get("key", "")).lower() == "user-agent":
                ua = _short_ua(str(item.get("value", "")))
                break

    req_parts: list[str] = []
    res_id = str(obj.get("resourceId") or "")
    if res_id:
        seg = res_id.rstrip("/").rsplit("/", 2)
        req_parts.append(f"res={'/'.join(seg[-2:])}")
    obj_key = obj.get("properties.objectKey") or props.get("objectKey")
    if obj_key:
        req_parts.append(f"obj={_clean_val(obj_key, 100)}")
    if obj.get("ResourceDisplayName"):
        req_parts.append(f"target={_clean_val(obj['ResourceDisplayName'], 64)}")
    req_uri = str(props.get("requestUri") or "")
    if req_uri:
        after = req_uri.split("://", 1)[-1]
        rpath = "/" + after.split("/", 1)[1] if "/" in after else "/"
        req_parts.append(f"uri={_clean_val(rpath, 120)}")
    t_res = obj.get("targetResources")
    if isinstance(t_res, list):
        for tr in t_res[:2]:
            if isinstance(tr, dict):
                tname = _clean_val(tr.get("displayName") or tr.get("userPrincipalName"), 64)
                ttype = _clean_val(tr.get("type"), 32)
                if tname:
                    req_parts.append(f"target={ttype}/{tname}" if ttype else f"target={tname}")
                for mp in (tr.get("modifiedProperties") or [])[:2]:
                    if isinstance(mp, dict) and mp.get("displayName"):
                        req_parts.append(f"mod={_clean_val(mp['displayName'], 40)}:{_clean_val(mp.get('newValue'), 60)}")

    fields = [
        f"op={full_op}",
        f"status={status}",
        f"err={err}" if err else "",
        f"actor={actor_str}" if actor_str else "",
        f"ip={ip}" if ip else "",
        f"ua={ua}" if ua else "",
        f"req={' '.join(req_parts)}" if req_parts else "",
    ]
    return " ".join(f for f in fields if f)


def _canonicalize_okta(obj: dict[str, Any]) -> str:
    """Canonicalize Okta System Log JSON into unified cloud/IdP `k=v` vocabulary."""
    ev_type = _clean_val(obj.get("eventType") or "okta_event", max_len=80)
    outcome = obj.get("outcome") if isinstance(obj.get("outcome"), dict) else {}
    res = str(outcome.get("result") or "SUCCESS")
    status = "Failure" if res.upper() in {"FAILURE", "DENY", "CHALLENGE"} else "Success"
    err = _clean_val(outcome.get("reason"), max_len=64) if status == "Failure" else ""

    actor = obj.get("actor") if isinstance(obj.get("actor"), dict) else {}
    atype = _clean_val(actor.get("type"), 32)
    aname = _clean_val(actor.get("alternateId") or actor.get("displayName"), 80)
    actor_str = f"{atype}/{aname}" if atype and aname else (aname or atype)

    client = obj.get("client") if isinstance(obj.get("client"), dict) else {}
    ip = _clean_val(client.get("ipAddress") or obj.get("client.ipAddress"), 48)
    raw_ua = (
        obj.get("client.userAgent.rawUserAgent")
        or ((client.get("userAgent") or {}).get("rawUserAgent") if isinstance(client.get("userAgent"), dict) else "")
        or ""
    )
    ua = _short_ua(str(raw_ua))

    targets = obj.get("target")
    req_parts: list[str] = []
    if isinstance(targets, list):
        for t in targets[:2]:
            if isinstance(t, dict):
                tn = _clean_val(t.get("displayName") or t.get("alternateId"), 64)
                tt = _clean_val(t.get("type"), 32)
                if tn:
                    req_parts.append(f"target={tt}/{tn}" if tt else f"target={tn}")

    fields = [
        f"op=okta:{ev_type}",
        f"status={status}",
        f"err={err}" if err else "",
        f"actor={actor_str}" if actor_str else "",
        f"ip={ip}" if ip else "",
        f"ua={ua}" if ua else "",
        f"req={' '.join(req_parts)}" if req_parts else "",
    ]
    return " ".join(f for f in fields if f)


def _canonicalize_mcp_tool_call(obj: dict[str, Any]) -> str:
    """Canonicalize Model Context Protocol (MCP) / AI-Agent tool-call audit events into unified `op=mcp:` form."""
    params = obj.get("params") if isinstance(obj.get("params"), dict) else {}
    rpc_method = str(obj.get("method") or obj.get("rpc_method") or "tools/call").strip()
    server = _clean_val(obj.get("mcp_server") or obj.get("server") or params.get("server") or "mcp", 48)
    tool = _clean_val(obj.get("tool_name") or obj.get("tool") or params.get("name") or rpc_method, 64)
    actor = _clean_val(obj.get("agent_id") or obj.get("actor") or obj.get("client_name") or "ai_agent", 64)
    delegated = _clean_val(obj.get("delegated_user") or obj.get("user") or "", 48)
    status = _clean_val(obj.get("status") or ("Failure" if obj.get("error") else "Success"), 24)
    err = _clean_val(obj.get("error_code") or (obj.get("error", {}).get("message") if isinstance(obj.get("error"), dict) else obj.get("error")), 64)
    args = obj.get("arguments") if isinstance(obj.get("arguments"), dict) else (params.get("arguments") if isinstance(params.get("arguments"), dict) else {})
    arg_parts = _flatten_compact_json(args, max_items=8) if args else []
    if not arg_parts and obj.get("arguments") and isinstance(obj.get("arguments"), str):
        arg_parts = [_clean_val(obj["arguments"], 220)]
    target = _clean_val(obj.get("target_uri") or obj.get("resource") or params.get("uri") or "", 140)
    fields = [
        f"op=mcp:{server}:{tool}",
        f"status={status}" if status else "",
        f"err={err}" if err else "",
        f"actor=Agent/{actor}" + (f"/{delegated}" if delegated else ""),
        f"target={target}" if target else "",
        f"args={' '.join(arg_parts)}" if arg_parts else "",
    ]
    return " ".join(f for f in fields if f)


def _canonicalize_json_obj(obj: dict[str, Any]) -> str:
    if "result" in obj and isinstance(obj["result"], dict) and len(obj) <= 4:
        obj = obj["result"]
    # 0b. Model Context Protocol (MCP) / AI Agent Tool-Call Telemetry
    if (
        obj.get("jsonrpc") == "2.0" and str(obj.get("method", "")).startswith(("tools/", "resources/", "prompts/"))
    ) or ("mcp_server" in obj) or ("tool_name" in obj and ("agent_id" in obj or "arguments" in obj)):
        return _canonicalize_mcp_tool_call(obj)
    # 1. OCSF System / Endpoint Activity (class_uid 1000-1999, e.g. Cisco EVM 1007 Process Activity)
    if "class_uid" in obj:
        try:
            cuid = int(obj["class_uid"])
        except Exception:
            cuid = 0
        if 1000 <= cuid < 2000:
            return _canonicalize_ocsf_process(obj)
        if "api" in obj or "metadata" in obj:
            return _canonicalize_ocsf_cloud(obj)
    if ("eventSource" in obj and "eventName" in obj) or ("userIdentity.type" in obj and "sourceIPAddress" in obj):
        if "userIdentity" not in obj and "userIdentity.type" in obj:
            norm = dict(obj)
            norm["userIdentity"] = {
                "type": obj.get("userIdentity.type", ""),
                "userName": obj.get("userIdentity.userName") or obj.get("userName", ""),
                "arn": obj.get("userIdentity.arn", ""),
            }
            if "requestParameters" not in norm:
                norm["requestParameters"] = {
                    k.split(".", 1)[1]: v for k, v in obj.items() if k.startswith("requestParameters.")
                }
            return _canonicalize_aws_cloudtrail(norm)
        return _canonicalize_aws_cloudtrail(obj)
    # 2b. Microsoft Entra ID / Azure Key Vault / Azure Activity / AppServiceHTTPLogs
    if (
        obj.get("category") in {"AppServiceHTTPLogs", "AuditEvent", "Administrative", "ApplicationManagement", "AuditLogs", "SignInLogs"}
        or "operationName" in obj
        or "properties.message" in obj
        or "ServicePrincipalName" in obj
        or "ResultType" in obj
        or "identity.claims.idtyp" in obj
        or "identity.claim.idtyp" in obj
    ):
        return _canonicalize_azure_entra(obj)
    # 2c. Okta System Log
    if "eventType" in obj or "client.userAgent.rawUserAgent" in obj:
        return _canonicalize_okta(obj)
    # 2d. W3C / IIS / Web Proxy JSON records
    if any(k in obj for k in ("cs-uri-stem", "c-uri", "cs-method", "CsMethod", "CsUriStem", "c-useragent", "cs-user-agent")):
        return _canonicalize_w3c_http_json(obj)
    # 3. Kubernetes API Server Audit
    if "verb" in obj and ("objectRef" in obj or "requestURI" in obj):
        return _canonicalize_k8s_audit(obj)
    # 4. Cilium Tetragon / Cisco Isovalent eBPF
    if any(k in obj for k in ("process_exec", "process_kprobe", "process_exit", "process_connect")):
        return _canonicalize_tetragon_ebpf(obj)
    # 4b. Tracee eBPF Kubernetes pod syscall aggregation window
    if "total_syscalls" in obj and ("pod_namespace" in obj or "unique_syscalls" in obj):
        return _canonicalize_tracee_ebpf_window(obj)
    if "bytes_in" in obj and "bytes_out" in obj and ("dst_port" in obj or "protocol" in obj):
        return _canonicalize_netflow(obj)
    # 5. Windows/Sysmon JSON or Sigma-style flat telemetry (Image / CommandLine / DNS / Registry / File)
    if any(k in obj for k in ("Image", "CommandLine", "ParentImage", "TargetImage", "TargetFilename", "TargetObject", "QueryName")):
        eid = str(obj.get("EventID") or obj.get("event_id") or "")
        if eid:
            op = _SYSMON_EID_OP.get(eid, "process_exec")
        elif "QueryName" in obj:
            op = "dns_query"
        elif "TargetObject" in obj:
            op = "registry_set"
        elif "TargetFilename" in obj and "CommandLine" not in obj:
            op = "file_create"
        else:
            op = "process_exec"
        fields = [
            f"op={op}",
            f"eid={eid}" if eid else "",
            f"user={_clean_val(obj.get('User') or obj.get('SubjectUserName'), 64)}" if (obj.get("User") or obj.get("SubjectUserName")) else "",
            f"bin={_clean_val(obj.get('Image') or obj.get('SourceImage') or obj.get('NewProcessName'), 140)}" if (obj.get("Image") or obj.get("SourceImage") or obj.get("NewProcessName")) else "",
            f"cmd={_clean_val(obj.get('CommandLine'), 280)}" if obj.get("CommandLine") else "",
            f"parent={_clean_val(obj.get('ParentImage') or obj.get('ParentProcessName'), 120)}" if (obj.get("ParentImage") or obj.get("ParentProcessName")) else "",
            f"pcmd={_clean_val(obj.get('ParentCommandLine'), 180)}" if obj.get("ParentCommandLine") else "",
            f"target={_clean_val(obj.get('TargetImage') or obj.get('TargetFilename') or obj.get('TargetObject') or obj.get('QueryName'), 160)}" if (obj.get("TargetImage") or obj.get("TargetFilename") or obj.get("TargetObject") or obj.get("QueryName")) else "",
            f"details={_clean_val(obj.get('Details'), 160)}" if obj.get("Details") else "",
            f"access={_clean_val(obj.get('GrantedAccess'), 24)}" if obj.get("GrantedAccess") else "",
        ]
        return " ".join(f for f in fields if f)
    # 6. Generic JSON telemetry (e.g., Falco, eBPF custom, Cisco EVM, DNS/web JSON)
    flat = _flatten_compact_json(obj, max_items=16)
    return " ".join(flat) if flat else ""


def _canonicalize_auditd_or_syslog(line: str) -> str:
    s = line.strip()
    if s.startswith("type="):
        s_clean = _AUDITD_PREFIX_RE.sub("", s)
        kv = dict(_AUDITD_KV_RE.findall(s_clean))
        ev_type = kv.get("type", "").upper()
        if ev_type == "EXECVE":
            args = [kv[k].strip('"') for k in sorted(kv) if re.fullmatch(r"a\d+", k)]
            cmd = _clean_val(" ".join(args), max_len=280)
            return f"op=process_exec cmd={cmd}"
        if ev_type in {"SYSCALL", "PROCTITLE"}:
            exe = _clean_val(kv.get("exe", "").strip('"'), max_len=120)
            comm = _clean_val(kv.get("comm", "").strip('"'), max_len=64)
            uid = kv.get("uid") or kv.get("euid") or ""
            key = _clean_val(kv.get("key", "").strip('"'), max_len=48)
            fields = [
                f"op={ev_type.lower()}",
                f"user=uid:{uid}" if uid else "",
                f"bin={exe or comm}" if (exe or comm) else "",
                f"key={key}" if key else "",
            ]
            return " ".join(f for f in fields if f)
    # Strip syslog timestamp prefix + UUID/hash noise while preserving full auth/command semantics
    s = _SYSLOG_TS_RE.sub("", s)
    s = _ISO_TS_RE.sub("<ts>", s)
    s = _UUID_RE.sub("<uuid>", s)
    s = _HEX_HASH_RE.sub("<hash>", s)
    return _clean_val(s, max_len=360)


def _canonicalize_http_request(text: str) -> str:
    """Canonicalize raw HTTP/1.1 requests or bare URLs, stripping standard browser header noise."""
    lines = text.splitlines()
    first = lines[0].strip()
    m = _HTTP_START_RE.match(first)
    if m:
        method = m.group(1).upper()
        raw_target = m.group(2)
    elif _BARE_URL_RE.match(first):
        method = "GET"
        raw_target = first
    else:
        return text

    # Strip scheme+host prefix from absolute URLs so `GET https://host/path?q=x` matches `GET /path?q=x`
    if raw_target.lower().startswith(("http://", "https://")):
        after_scheme = raw_target.split("://", 1)[1]
        raw_target = "/" + after_scheme.split("/", 1)[1] if "/" in after_scheme else "/"

    if "?" in raw_target:
        path, query = raw_target.split("?", 1)
    else:
        path, query = raw_target, ""

    headers: list[str] = []
    body_lines: list[str] = []
    in_body = False
    # Pre-scan for RFC-7230 smuggling cues (Transfer-Encoding or duplicate Content-Length) so we keep Content-Length
    raw_hdr_names = [ln.split(":", 1)[0].strip().lower() for ln in lines[1:] if ":" in ln]
    keep_content_length = ("transfer-encoding" in raw_hdr_names) or (raw_hdr_names.count("content-length") > 1)
    for ln in lines[1:]:
        if not in_body:
            if not ln.strip():
                in_body = True
                continue
            if ":" in ln:
                h_name, h_val = ln.split(":", 1)
                hn_low = h_name.strip().lower()
                hv = _HEX_HASH_RE.sub("<hash>", h_val.strip())
                if not hv:
                    continue
                if hn_low in _HTTP_BOILERPLATE_HEADERS and not (hn_low == "content-length" and keep_content_length):
                    continue
                # Strip standard RFC-1123 Host headers while preserving anomalous Host values
                if hn_low == "host" and re.fullmatch(r"[A-Za-z0-9.-]+(?::\d{1,5})?", hv):
                    continue
                # Strip purely opaque RFC-6265 Cookie pairs (`JSESSIONID=<hash>`, `sessionid=abc`, `secure=true`)
                # while preserving ANY cookie containing injection/metacharacter syntax (', ", <, $, {, %, .., /, spaces)!
                if hn_low == "cookie":
                    susp_pairs: list[str] = []
                    for pair in hv.split(";"):
                        ps = pair.strip()
                        if not ps:
                            continue
                        if "=" in ps:
                            ck, cv = ps.split("=", 1)
                            ck_s, cv_s = ck.strip(), cv.strip()
                            is_benign_kv = (
                                bool(re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", ck_s))
                                and (cv_s == "<hash>" or bool(re.fullmatch(r"[A-Za-z0-9_.:-]{0,128}", cv_s)))
                                and ".." not in cv_s
                                and ".." not in ck_s
                            )
                            if not is_benign_kv:
                                susp_pairs.append(ps)
                        elif not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", ps):
                            susp_pairs.append(ps)
                    if not susp_pairs:
                        continue
                    hv = "; ".join(susp_pairs)
                # Strip scheme+domain prefix from Referer/Origin while keeping path/query (preserves XSS/SQLi in Referer)
                if hn_low in {"referer", "origin"} and hv.lower().startswith(("http://", "https://")):
                    after = hv.split("://", 1)[1]
                    hv = "/" + after.split("/", 1)[1] if "/" in after else "/"
                    if hv == "/":
                        continue
                # Scrub syntax-safe Authorization / API-key tokens (preserving injected headers verbatim!)
                hv = _scrub_secret_header_value(hn_low, hv)
                headers.append(f"{h_name.strip()}:{hv[:180]}")
            else:
                in_body = True
                body_lines.append(ln)
        else:
            body_lines.append(ln)

    body = "\n".join(body_lines).strip()

    #   1. Recursive URL decoding (up to 2 passes) + HTML entity + JSON `\uXXXX` / `\xXX` decoding
    #      so obfuscated XSS/SQLi (e.g. `\u006a\u0061\u0076\u0061\u0073\u0063...`) is exposed cleanly.
    #   2. Run-length collapsing (`AAAA...` x 8192 -> `AAAA<rep:8192>`) + head+tail slicing
    #      so 8KB buffer-padding WAF evasions never push trailing exploits past the truncation cap.
    #   3. Overlong/invalid UTF-8 (`\ufffd+`) marked as `<bad_utf8>`.
    #   4. Body newlines collapse to space (NOT ` ; `), while path/query CRLFs emit `<crlf>`.
    def _decode_unicode_and_hex(s: str) -> str:
        if "\\u" in s or "\\U" in s:
            def _u_sub(m: re.Match[str]) -> str:
                cp = int(m.group(1), 16)
                return chr(cp) if (0x20 <= cp <= 0x7E or cp in (0x09, 0x0A, 0x0D)) else m.group(0)
            s = re.sub(r"\\u([0-9a-fA-F]{4})", _u_sub, s)
        if "\\x" in s:
            def _x_sub(m: re.Match[str]) -> str:
                cp = int(m.group(1), 16)
                return chr(cp) if (0x20 <= cp <= 0x7E or cp in (0x09, 0x0A, 0x0D)) else m.group(0)
            s = re.sub(r"\\x([0-9a-fA-F]{2})", _x_sub, s)
        if "&#" in s:
            s = html.unescape(s)
        return s

    def _collapse_padding(s: str) -> str:
        # Collapse repetitive 24+ char padding runs (e.g. 8KB `A` buffer-overflow/WAF bypass padding)
        return re.sub(r"([A-Za-z0-9_=+-])\1{23,}", lambda m: f"{m.group(1)*4}<rep:{len(m.group(0))}>", s)

    def _head_tail_cap(s: str, max_len: int) -> str:
        if len(s) <= max_len:
            return s
        head_n = int(max_len * 0.65)
        tail_n = max(32, max_len - head_n - 5)
        return s[:head_n] + " ... " + s[-tail_n:]

    def _normalize_rfc3986_safe_path(p: str) -> str:
        """Resolve safe in-root relative paths (`/files/../images/logo.png` -> `/images/logo.png`)
        per RFC 3986 Section 5.2.4, while preserving root-escaping `../../` and sensitive-target traversals."""
        if ".." not in p or "\\" in p:
            return p
        depth = 0
        for seg in p.split("/"):
            if not seg or seg == ".":
                continue
            if seg == "..":
                depth -= 1
                if depth < 0:
                    return p  # Escapes webroot -> keep explicit traversal signal!
            else:
                depth += 1
        norm = posixpath.normpath(p)
        if p.endswith("/") and not norm.endswith("/"):
            norm += "/"
        if re.search(
            r"(?i)(/etc/|/proc/|/windows/|win\.ini|boot\.ini|\.env\b|\.git/|\.ssh/|wp-config|web\.config|passwd|shadow)",
            norm,
        ):
            return p
        return norm

    def _percent_decode_once(s: str) -> str:
        """Decode `%XX` / `+` trying UTF-8 first, then printable ISO-8859-1/Latin-1 (e.g. Spanish/French
        accented names `%E1`/`%E9`/`%F1`), while flagging overlong UTF-8 (`%C0%AF`) as `<bad_utf8>`!"""
        if "%" not in s and "+" not in s:
            return s
        # Detect explicit overlong UTF-8 evasion byte sequences (`%C0`/`%C1` or `%E0%80..%9F`) BEFORE decoding
        if re.search(r"(?i)%(?:c[01]|e0%[89][0-9a-f]|f0%8[0-9a-f])", s):
            s = re.sub(r"(?i)%(?:c[01]|e0%[89][0-9a-f]|f0%8[0-9a-f])(?:%[0-9a-f]{2})?", " <bad_utf8> ", s)
        raw_b = urllib.parse.unquote_to_bytes(s.replace("+", " "))
        try:
            return raw_b.decode("utf-8")
        except UnicodeDecodeError:
            # Valid printable ISO-8859-1 / Latin-1 text (0xA0..0xFF accented chars, no raw binary control bytes)
            out_chars: list[str] = []
            for b in raw_b:
                if b == 0:
                    out_chars.append(" <nul> ")
                elif b >= 0xA0 or b in (0x09, 0x0A, 0x0D) or 0x20 <= b <= 0x7E:
                    out_chars.append(chr(b))
                else:
                    out_chars.append(" <bad_utf8> ")
            return "".join(out_chars)

    def _decode_http_field(s: str, max_len: int, is_body: bool = False) -> str:
        if not s:
            return ""
        if re.search(r"%[0-9a-fA-F]{2}", s):
            s = _percent_decode_once(s)
            if re.search(r"%[0-9a-fA-F]{2}", s):
                s = _percent_decode_once(s)
        s = _decode_unicode_and_hex(s)
        s = s.replace("\x00", " <nul> ")
        if "\ufffd" in s:
            s = re.sub(r"\ufffd+", " <bad_utf8> ", s)
        s = _collapse_padding(s)
        nl_rep = " " if is_body else " <crlf> "
        s = s.replace("\r\n", nl_rep).replace("\n", nl_rep).replace("\r", nl_rep)
        s = _WHITESPACE_RE.sub(" ", s).strip()
        return _head_tail_cap(s, max_len)

    dec_path = _normalize_rfc3986_safe_path(_decode_http_field(path, 260, is_body=False))
    dec_query = _scrub_syntax_safe_pii(_decode_http_field(query, 500, is_body=False))
    dec_body = _scrub_syntax_safe_pii(_decode_http_field(body, 800, is_body=True))

    # Put body BEFORE verbose headers (Cookie/User-Agent) so POST payloads never get truncated at 512 tok
    fields = [
        f"method={method}",
        f"path={dec_path}",
        f"query={dec_query}" if dec_query else "",
        f"body={dec_body}" if dec_body else "",
        f"hdr={' ; '.join(headers[:8])}" if headers else "",
    ]
    return " ".join(f for f in fields if f)


def scrub_pii(text: str) -> str:
    """Redact sensitive tokens, credentials, SSNs, and payment card numbers while preserving exploit syntax."""
    return _scrub_syntax_safe_pii(text)


def canonicalize_log(text: str, dedupe_events: bool = True, max_events: int = 40) -> str:
    """Canonicalize a single log event or multi-event session into compact unified `k=v` form.

    Auto-detects HTTP/1.1 requests, bare URLs, JSON/OCSF/CloudTrail/K8s/Tetragon objects, Sysmon XML,
    and Linux auditd/syslog lines. Returns plain text untouched when no structured log pattern matches.
    """
    stripped = text.strip()
    if not stripped:
        return stripped

    # 1. Raw HTTP/1.1 request or bare HTTP URL (single or multi-line with headers/body)
    first_line = stripped.splitlines()[0].strip()
    if _HTTP_START_RE.match(first_line) or _BARE_URL_RE.match(first_line):
        return _canonicalize_http_request(stripped)

    # 2. Single JSON document (pretty-printed or single-line)
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            obj = json.loads(stripped, strict=False)
            if isinstance(obj, dict):
                # Handle wrapped CloudTrail `{"Records": [...]}` bundles
                if "Records" in obj and isinstance(obj["Records"], list):
                    lines_out = [_canonicalize_json_obj(r) for r in obj["Records"][:max_events] if isinstance(r, dict)]
                    return _dedupe_join(lines_out, dedupe_events)
                return _canonicalize_json_obj(obj)
        except Exception:
            pass

    # 2b. Multi-line or concatenated Windows/Linux Event XML blocks (`<Event>...</Event>`)
    if "<Event" in stripped and "</Event>" in stripped:
        xml_blocks = re.findall(r"<Event\b[^>]*>.*?</Event>", stripped, flags=re.DOTALL)
        if xml_blocks:
            canon_xml = [_canonicalize_sysmon_xml(blk) for blk in xml_blocks]
            return _dedupe_join([c for c in canon_xml if c], dedupe_events, max_events=max_events)

    # 3. Multi-line session (JSONL, Sysmon XML lines, Linux auditd/sshd/web logs)
    raw_lines = [ln.strip() for ln in stripped.splitlines() if ln.strip() and ln.strip() != "..."]
    if not raw_lines:
        return stripped

    # Check if this looks like structured telemetry at all (don't mangle natural-language prompts)
    looks_structured = any(
        ln.startswith("{") or ln.startswith("<Event") or ln.startswith("type=") or _SYSLOG_TS_RE.match(ln)
        for ln in raw_lines[:5]
    )
    if not looks_structured:
        return stripped

    canon_lines: list[str] = []
    for ln in raw_lines:
        if ln.startswith("{") and ln.endswith("}"):
            try:
                obj = json.loads(ln, strict=False)
                if isinstance(obj, dict):
                    c = _canonicalize_json_obj(obj)
                    if c:
                        canon_lines.append(c)
                    continue
            except Exception:
                pass
        if ln.startswith("<Event"):
            c = _canonicalize_sysmon_xml(ln)
            if c:
                canon_lines.append(c)
            continue
        c = _canonicalize_auditd_or_syslog(ln)
        if c:
            canon_lines.append(c)

    if not canon_lines:
        return stripped
    return _dedupe_join(canon_lines, dedupe_events, max_events=max_events)


def _dedupe_join(lines: list[str], dedupe_events: bool, max_events: int = 40) -> str:
    if not dedupe_events:
        return "\n".join(lines[:max_events])
    # Aggregate exact duplicates and prioritize rare events (count <= 2) before repetitive polling bursts
    # so 1-line attacks buried behind `ps (x88)` or `svchost (x15)` never get truncated at 512 tokens.
    counts: dict[str, int] = {}
    order: list[str] = []
    for ln in lines:
        if ln not in counts:
            counts[ln] = 1
            order.append(ln)
        else:
            counts[ln] += 1
    rare = [ln for ln in order if counts[ln] <= 2]
    frequent = [ln for ln in order if counts[ln] > 2]
    prioritized = rare + frequent
    out = [f"{ln} (x{counts[ln]})" if counts[ln] > 1 else ln for ln in prioritized[:max_events]]
    return "\n".join(out)

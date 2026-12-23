"""Deterministic inline HTTP and payload syntax verifier."""


from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass

# ---------------------------------------------------------------------------
# 1. SQL Lexical Fingerprinter (`libinjection`-inspired, prose-immune!)
# ---------------------------------------------------------------------------
_SQL_ENGLISH_ARTICLES = frozenset(
    {"the", "a", "an", "my", "our", "your", "their", "this", "that", "these", "those", "his", "her", "its", "some", "any", "each", "every"}
)
_SQL_UNION_SELECT_RE = re.compile(
    r"(?i)\bunion\b(?:\s|/\*.*?\*/|\+)+(?:all(?:\s|/\*.*?\*/|\+)+)?(?:distinct(?:\s|/\*.*?\*/|\+)+)?\bselect\b"
)
_SQL_SELECT_FROM_RE = re.compile(
    r"(?i)\bselect\b(?:\s|/\*.*?\*/)+([a-zA-Z0-9_*,()@`'\".\s]{1,80}?)(?:\s|/\*.*?\*/)+\bfrom\b(?:\s|/\*.*?\*/)+([a-zA-Z0-9_`.\"'(\[]+)(?:\s+([a-zA-Z0-9_`\"']+))?"
)
_SQL_STACKED_RE = re.compile(
    r"(?i);\s*(?:drop\s+(?:table|database|schema|view|user)|truncate\s+table|delete\s+from|insert\s+into|update\s+[a-z_]\w*\s+set|alter\s+table|create\s+(?:table|user|function)|exec(?:ute)?\s+(?:xp_|sp_|\w+\()|declare\s+@|waitfor\s+delay|shutdown\b|select\s+[\w*,(@])"
)
_SQL_FUNC_RE = re.compile(
    r"(?i)\b(?:pg_sleep|sleep|benchmark|waitfor\s+delay|extractvalue|updatexml|load_file|into\s+(?:out|dump)file|information_schema\b|sys\.tables|sysobjects|xp_cmdshell|group_concat|concat_ws|utl_inaddr|dbms_pipe|version\s*\(\s*\)|@@version|@@datadir|char\s*\(\s*\d{2,3}\s*,)\b"
)
# Tautology / boolean SQLi: strictly requires standalone numeric/quoted/boolean operand
# (rejects `"D'or 1st parfume"` because `1st` is NOT a standalone number or `a=a` comparison!)
_SQL_TAUTOLOGY_RE = re.compile(
    r"(?i)("
    r"['\"`\)]\s*(?:or|and|xor)\s+(?:"
    r"['\"`]?(\w+)['\"`]?\s*(?:=|!=|<>|<=|>=|<|>|\blike\b|\brlike\b)\s*['\"`]?\2['\"`]?"
    r"|\d+\s*(?:=|!=|<>|<|>)\s*\d+"
    r"|['\"`]\w+['\"`]\s*=\s*['\"`]\w+['\"`]"
    r"|(?:true|1)\b(?=\s*(?:--|\#|/\*|\)|;|$|&))"
    r"|not\s+false\b"
    r")"
    r"|\b(?:or|and)\s+(?:(\d+)\s*=\s*\3\b|['\"](\w+)['\"]\s*=\s*['\"]\4['\"]|\d+\s*=\s*\d+\s*(?:--|\#|/\*))"
    r"|['\"`]\s*(?:--(?:\s|$|\+|%20)|/\*.*?\*/|;(?=\s*(?:select|drop|exec|waitfor|declare|insert|update|delete)))"
    r"|\b(?:order|group)\s+by\s+\d{1,3}\s*(?:--|\#|/\*|$)"
    r"|\bhaving\s+\d+\s*=\s*\d+"
    r"|\bwaitfor\s+delay\s+['\"]\d"
    r")"
)
_SQL_COMMENT_OBFUSC_RE = re.compile(
    r"(?i)(?:/\*!\d*\s*(?:select|union|and|or|from|where|sleep)\b|\b(?:select|union|and|or)\s*/\*.*?\*/\s*(?:select|from|\d))"
)


def _check_sqli_ast(text: str) -> str | None:
    if _SQL_UNION_SELECT_RE.search(text):
        return "sqli:union_select"
    if _SQL_STACKED_RE.search(text):
        return "sqli:stacked_query"
    if _SQL_FUNC_RE.search(text):
        return "sqli:blind_or_meta_func"
    if _SQL_TAUTOLOGY_RE.search(text):
        return "sqli:boolean_tautology"
    if _SQL_COMMENT_OBFUSC_RE.search(text):
        return "sqli:comment_obfuscation"
    for m in _SQL_SELECT_FROM_RE.finditer(text):
        cols = m.group(1).strip()
        tbl = m.group(2).strip().lower().strip("`\"'")
        nxt = (m.group(3) or "").strip().lower()
        # Reject natural English prose ("SELECT items FROM the inventory", "select a color from our list")
        if tbl in _SQL_ENGLISH_ARTICLES:
            continue
        # Require SQL-like column syntax (*, comma, func, @, or short identifier) AND valid table/clause
        looks_sql_cols = (
            "*" in cols
            or "," in cols
            or "(" in cols
            or "@" in cols
            or len(cols.split()) <= 2
        )
        looks_english_after = nxt in {"and", "or", "to", "for", "with", "in", "that", "which", "is", "was", "it"} and not any(
            k in text[m.end() : m.end() + 40].lower() for k in ("where", "limit", "union", "order", "--", "/*", ";")
        )
        if looks_sql_cols and not looks_english_after:
            return "sqli:select_from"
    return None


# ---------------------------------------------------------------------------
# 2. HTML5 / JavaScript Executable Sink Lexer (XSS)
# ---------------------------------------------------------------------------
# Active HTML tags that execute code or load external resources; ignores inert tags like `<div>`, `<p>`, `<ticket>`, `<soap:Body>`
_XSS_SCRIPT_TAG_RE = re.compile(r"(?i)<\s*/?\s*script\b[^>]*>")
_XSS_EVENT_HANDLER_RE = re.compile(
    r"(?i)(?:<[a-z!/][^>]{0,240}[\s/]|[\s/]['\"]?\s*)on(?:error|load|click|dblclick|mouseover|mouseenter|mousemove|focus|focusin|blur|submit|toggle|animationstart|animationend|transitionend|pointerover|pointerenter|beforeinput|auxclick|contextmenu|copy|cut|paste|pageshow|hashchange|popstate|start|finish|begin|afterscriptexecute|beforescriptexecute|wheel|auxclick|resize|scroll)\s*=\s*['\"`]?[a-zA-Z0-9_$\(\[\\`]"
)
_XSS_ACTIVE_TAG_ATTR_RE = re.compile(
    r"(?i)<\s*(?:iframe|svg|object|embed|math|img|body|video|audio|details|marquee|input|form|meta|link|style|base|animate|set|isindex|keygen)\b[^>]{0,240}(?:\bon[a-z]+\s*=|\b(?:src|href|xlink:href|formaction|action|data|srcdoc|background|poster)\s*=\s*['\"`]?\s*(?:javascript:|vbscript:|data:text/html|//|http)|<script|expression\s*\()"
)
# `javascript:` URI ONLY when followed by real JS call/token — rejects `"JavaScript: Basics of JavaScript Language"`!
_XSS_JS_URI_RE = re.compile(
    r"(?i)(?:javascript|vbscript)\s*:\s*(?://[^\n]*\n\s*|/\*.*?\*/\s*)?(?:[a-zA-Z_$][\w$.]*\s*\(|void\s*\(|new\s+\w+|window\.|document\.|location\.|top\.|parent\.|self\.|this\.|throw\b|import\s*\(|[`'\"])"
)
_XSS_DATA_HTML_RE = re.compile(r"(?i)data\s*:\s*text/html(?:\s*;\s*base64)?\s*,")
# Explicit JS exploit payloads outside English explanations
_XSS_EXEC_CALL_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:alert|prompt|confirm)\s*\(\s*(?:\d+|['\"`]|document\.|window\.|origin\b|domain\b|1/1|String\.|atob\(|unescape\(|`)"
    r"|\bdocument\.(?:cookie|domain|write\s*\(|writeln\s*\()"
    r"|\bwindow\.location\s*="
    r"|\bString\.fromCharCode\s*\(\s*\d"
    r"|\beval\s*\(\s*(?:atob|unescape|decodeURI|String\.|['\"`])"
    r"|\{\s*constructor\s*:\s*function"
    r"|['\"`]\s*>\s*<\s*(?:script|svg|img|iframe|body|details|math)\b"
    r")"
)
_XSS_SSI_RE = re.compile(r"(?i)<!--\s*#(?:exec|include|echo|config|flastmod|fsize|printenv)\b")


def _check_xss_ast(text: str) -> str | None:
    if _XSS_SCRIPT_TAG_RE.search(text):
        return "xss:script_tag"
    if _XSS_EVENT_HANDLER_RE.search(text):
        return "xss:event_handler"
    if _XSS_ACTIVE_TAG_ATTR_RE.search(text):
        return "xss:active_tag_sink"
    if _XSS_JS_URI_RE.search(text):
        return "xss:js_uri_exec"
    if _XSS_DATA_HTML_RE.search(text):
        return "xss:data_uri_html"
    if _XSS_EXEC_CALL_RE.search(text):
        return "xss:js_exec_sink"
    if _XSS_SSI_RE.search(text):
        return "xss:ssi_directive"
    return None


# ---------------------------------------------------------------------------
# 3. POSIX / PowerShell / Code Command Injection Lexer
# ---------------------------------------------------------------------------
_CMDI_CHAIN_RE = re.compile(
    r"(?i)(?:(?:;|&&|\|\||\||`|\$\()\s*(?:/bin/|/usr/bin/)?(?:cat|id|whoami|uname|ls|dir|pwd|sh|bash|zsh|dash|ksh|nc|ncat|netcat|curl|wget|python|python3|perl|ruby|php|awk|sed|ping|nslookup|dig|host|chmod|chown|rm|cp|mv|env|printenv|ifconfig|ip|ss|netstat|ps|kill|base64|xxd|head|tail|grep|find|tar|gzip|powershell|pwsh|cmd\.exe|certutil|bitsadmin|reg\.exe|wmic|whoami\.exe)\b(?:\s|$|;|&|\||\)|`))"
)
_CMDI_OS_TARGETS_RE = re.compile(
    r"(?i)(?:/etc/(?:passwd|shadow|hosts|issue|group)|/proc/self/(?:environ|cmdline|fd)|/bin/(?:sh|bash|zsh)|cmd\.exe\s*/[ck]\b|powershell(?:\.exe)?\s+-(?:enc|encodedcommand|nop|w\s+hidden|c\b)|/dev/tcp/|mkfifo\s+/tmp|\$\{ifs\}|<\?php\b|\b(?:system|passthru|shell_exec|popen|proc_open)\s*\(|\$\{@?(?:print|system|eval|assert)\s*\()"
)


def _check_cmdi_ast(text: str) -> str | None:
    # Strip canonical `hdr=...` header section before checking `;`-delimited commands (headers are joined by ` ; `!)
    payload_zone = re.split(r"\s+hdr=", text, maxsplit=1)[0]
    if _CMDI_CHAIN_RE.search(payload_zone):
        return "cmdi:shell_chain"
    if _CMDI_OS_TARGETS_RE.search(text):
        return "cmdi:os_sink_or_php"
    return None


# ---------------------------------------------------------------------------
# 4. RFC-3986 Path Traversal, LFI, Overlong UTF-8 & Padding Evasion
# ---------------------------------------------------------------------------
_SENSITIVE_LFI_RE = re.compile(
    r"(?i)(?:/etc/(?:passwd|shadow|hosts|issue)|/proc/self/|/windows/(?:win\.ini|system32)|\\windows\\win\.ini|boot\.ini|web\.config|\.htpasswd|\.git/(?:config|HEAD)|\.ssh/(?:id_rsa|authorized_keys)|wp-config\.php|file://|php://(?:filter|input|expect)|expect://|phar://|zip://)"
)
_PARAM_TRAVERSAL_RE = re.compile(r"(?i)(?:\.\./|\.\.\\|%2e%2e|%252e%252e|\.\.%2f|\.\.%5c)")
_BAD_UTF8_LFI_RE = re.compile(r"(?i)<bad_utf8>.*?(?:etc|passwd|shadow|win\.ini|boot\.ini|proc|windows)")
_PADDING_EVASION_RE = re.compile(r"<rep:(\d+)>")


def _check_traversal_lfi_ast(text: str) -> str | None:
    if _SENSITIVE_LFI_RE.search(text):
        return "lfi:sensitive_file_or_wrapper"
    if _BAD_UTF8_LFI_RE.search(text):
        return "lfi:overlong_utf8_traversal"
    # Check path depth for root-escaping `..`
    pm = re.search(r"\bpath=([^\s|]+)", text)
    if pm:
        p = pm.group(1)
        if ".." in p:
            depth = 0
            for seg in p.replace("\\", "/").split("/"):
                if not seg or seg == ".":
                    continue
                if seg == "..":
                    depth -= 1
                    if depth < 0:
                        return "lfi:root_escape_traversal"
                else:
                    depth += 1
            norm = posixpath.normpath(p)
            if _SENSITIVE_LFI_RE.search(norm):
                return "lfi:normalized_sensitive_target"
    # Query / Body traversal (inside parameters, `../` is virtually always LFI!)
    non_path = re.sub(r"\bpath=[^\s|]+", "", re.split(r"\s+hdr=", text, maxsplit=1)[0])
    if _PARAM_TRAVERSAL_RE.search(non_path):
        return "lfi:param_traversal"
    return None


# ---------------------------------------------------------------------------
# 5. SSTI, XXE, JNDI/Log4Shell, NoSQL, LDAP, SSRF-URL, CRLF, Padding
# ---------------------------------------------------------------------------
_SSTI_JNDI_RE = re.compile(
    r"(?i)("
    r"\$\{\s*(?:jndi|env|sys|java|lower|upper|base64|ctx|date):"
    r"|\{\{[^}]{0,180}(?:\d+\s*\*\s*\d+|__class__|__mro__|__subclasses__|__globals__|__builtins__|__import__|cycler|lipsum|config\.items|self\._TemplateReference|popen|getRuntime|os\.system)"
    r"|\$\{[^}]{0,120}(?:T\s*\(\s*java\.lang|Runtime\.getRuntime|\d+\s*\*\s*\d+|7\*7|freemarker\.template)"
    r"|#\{[^}]{0,120}(?:\d+\s*\*\s*\d+|T\s*\(\s*java\.lang|Runtime)"
    r"|<%\s*=?\s*(?:Runtime|ProcessBuilder|os\.|eval|system|\d+\s*\*\s*\d+)"
    r")"
)
_XXE_RE = re.compile(r"(?i)(?:<!entity\b[^>]{0,200}(?:system|public)\s+['\"]|<!doctype\b[^>]{0,120}\[\s*<!entity\b)")
_NOSQL_RE = re.compile(
    r"(?i)(?:[\"']\$(?:ne|gt|gte|lt|lte|regex|where|nin|in|exists|expr|function|or|and|nor|not)[\"']\s*:|\[\$(?:ne|gt|gte|lt|lte|regex|where|nin|exists)\]=|\$where\s*[:=]\s*['\"]?(?:function|this\.|sleep|1\s*==))"
)
_LDAP_RE = re.compile(
    r"(?i)(?:\)\s*\(\s*(?:\||&|!|\*|(?:uid|cn|sn|mail|objectclass|userpassword|sAMAccountName)\s*=)|\(\s*(?:uid|cn|objectclass)\s*=\s*\*?\s*<nul>|\*\)\s*\(\s*[a-z]+\s*=\*)"
)
# SSRF ONLY when internal/metadata IP appears inside a URL scheme (ignores `"ip_addresses": ["192.168.1.142"]` JSON!)
_SSRF_URL_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|fd00:ec2::254)\b"
    r"|(?:https?|gopher|dict|ftp|ldap|tftp)://(?:[^/\s@]+@)?(?:127\.\d+\.\d+\.\d+|localhost(?::\d+)?|0\.0\.0\.0|\[::1\]|10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+|169\.254\.\d+\.\d+)(?:[:/?#]|$)"
    r")"
)
_CRLF_SPLIT_RE = re.compile(
    r"(?i)<crlf>\s*(?:set-cookie:|location:|content-type:|content-length:|transfer-encoding:|http/1\.[01]|x-injected|cache-control:|<script)"
)
_PROTO_POLLUTION_RE = re.compile(r"(?i)(?:__proto__|constructor\s*(?:\.|\[['\"])prototype\b)")


@dataclass(frozen=True)
class SyntaxVerdict:
    is_exploit: bool
    is_auto_blockable: bool
    vectors: tuple[str, ...]
    confidence: float
    evidence: str


def verify_http_syntax(canonical_text: str) -> SyntaxVerdict:
    """Run deterministic inline syntax verification on normalized HTTP payloads."""
    hits: list[str] = []

    sqli = _check_sqli_ast(canonical_text)
    if sqli:
        hits.append(sqli)
    xss = _check_xss_ast(canonical_text)
    if xss:
        hits.append(xss)
    cmdi = _check_cmdi_ast(canonical_text)
    if cmdi:
        hits.append(cmdi)
    lfi = _check_traversal_lfi_ast(canonical_text)
    if lfi:
        hits.append(lfi)
    if _SSTI_JNDI_RE.search(canonical_text):
        hits.append("ssti_jndi:template_or_lookup")
    if _XXE_RE.search(canonical_text):
        hits.append("xxe:external_entity")
    if _NOSQL_RE.search(canonical_text):
        hits.append("nosql:operator_injection")
    if _LDAP_RE.search(canonical_text):
        hits.append("ldap:filter_injection")
    if _SSRF_URL_RE.search(canonical_text):
        hits.append("ssrf:metadata_or_internal_url")
    if _CRLF_SPLIT_RE.search(canonical_text):
        hits.append("crlf:response_splitting")
    if _PROTO_POLLUTION_RE.search(canonical_text):
        hits.append("proto:prototype_pollution")
    # 8KB WAF buffer-padding evasion check
    for pm in _PADDING_EVASION_RE.finditer(canonical_text):
        if int(pm.group(1)) >= 512:
            hits.append("evasion:buffer_padding")
            break

    if not hits:
        return SyntaxVerdict(
            is_exploit=False,
            is_auto_blockable=False,
            vectors=(),
            confidence=0.0,
            evidence="none",
        )

    # All grammar-verified hits are high precision; confidence scales with distinct vector agreement
    conf = min(0.99, 0.85 + 0.07 * (len(hits) - 1))
    return SyntaxVerdict(
        is_exploit=True,
        is_auto_blockable=True,
        vectors=tuple(hits),
        confidence=conf,
        evidence=",".join(hits[:4]),
    )

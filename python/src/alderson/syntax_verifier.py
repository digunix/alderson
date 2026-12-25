"""Deterministic inline HTTP and payload syntax verifier with SQL-in-prose context guards."""


from __future__ import annotations

import json
import posixpath
import re
import urllib.parse
from dataclasses import dataclass

# ---------------------------------------------------------------------------
# 1. SQL Lexical Fingerprinter (prose-aware)
# ---------------------------------------------------------------------------
_SQL_ENGLISH_NON_TABLES = frozenset(
    {
        "the",
        "a",
        "an",
        "my",
        "our",
        "your",
        "their",
        "this",
        "that",
        "these",
        "those",
        "his",
        "her",
        "its",
        "some",
        "any",
        "each",
        "every",
        "all",
        "both",
        "other",
        "another",
        "many",
        "most",
        "more",
        "multiple",
        "different",
        "various",
        "available",
        "existing",
        "selected",
        "dropdown",
        "menu",
        "list",
        "inventory",
        "catalog",
        "options",
        "here",
        "below",
        "above",
    }
)
_SQL_UNION_SELECT_RE = re.compile(
    r"(?i)(?:"
    r"(?:['\"`)\d;=]|\*/)\s*\bunion\b(?:\s|/\*.*?\*/|\+)+(?:all(?:\s|/\*.*?\*/|\+)+)?(?:distinct(?:\s|/\*.*?\*/|\+)+)?\bselect\b"
    r"|\bunion\b(?:\s|/\*.*?\*/|\+)+(?:all(?:\s|/\*.*?\*/|\+)+)?(?:distinct(?:\s|/\*.*?\*/|\+)+)?\bselect\b(?:\s|/\*.*?\*/|\+)+(?:\*|\bnull\b|\d+|@@|['\"`(]|0x|[a-z_]\w*\s*,|[a-z_]\w*(?:\.[a-z_]\w*)?\s+\bfrom\b)"
    r")"
)
_SQL_SELECT_FROM_RE = re.compile(
    r"(?i)\bselect\b(?:\s|/\*.*?\*/)+([a-zA-Z0-9_*,()@`'\".\s]{1,80}?)(?:\s|/\*.*?\*/)+\bfrom\b(?:\s|/\*.*?\*/)+([a-zA-Z0-9_`.\"'(\[]+)(?:\s+([a-zA-Z0-9_`\"']+))?"
)
_SQL_STACKED_RE = re.compile(
    r"(?i);\s*(?:drop\s+(?:table|database|schema|view|user)\b|truncate\s+table\b|delete\s+from\b|insert\s+into\b|update\s+[a-z_]\w*\s+set\b|alter\s+table\b|create\s+(?:table|user|function)\b|exec(?:ute)?\s+(?:xp_|sp_|\w+\()|declare\s+@|waitfor\s+delay\b|shutdown\b|select\s+[\w*,(@])"
)
# Require parentheses on SQL function names so plain English words like "sleep" or "benchmark" never trigger.
_SQL_FUNC_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:pg_sleep|sleep|benchmark|extractvalue|updatexml|load_file|group_concat|concat_ws)\s*\("
    r"|\bwaitfor\s+delay\b"
    r"|\binto\s+(?:out|dump)file\s+['\"]"
    r"|\b(?:from|join)\s+(?:information_schema\.[a-z_]+|sys\.tables|sysobjects)\b"
    r"|\b(?:xp_cmdshell|utl_inaddr|dbms_pipe)\b"
    r"|\bversion\s*\(\s*\)"
    r"|@@(?:version|datadir)\b"
    r"|\bchar\s*\(\s*\d{2,3}\s*,"
    r")"
)
# Tautology / boolean SQLi: requires standalone numeric/quoted/boolean operand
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
_SQL_BREAKOUT_RE = re.compile(
    r"(?i)(?:['\"`]\s*(?:(?:or|and|xor|union)\b|;|--|\#|/\*)|\b(?:or|and)\s+(?:\d+\s*=\s*\d+|['\"]\w+['\"]\s*=\s*['\"]\w+['\"])|;\s*(?:drop|delete|insert|update|select|exec|declare|waitfor)\b|\(\s*select\b|(?:pg_sleep|sleep|benchmark)\s*\(|--\s|/\*)"
)
_SEARCH_QUERY_KEYS = frozenset({"q", "query", "search", "s", "keyword", "keywords", "term", "prompt", "question"})
_SQL_LEADING_BREAKOUT_RE = re.compile(r"^\s*(?:['\"`]|(?:\d+\s*['\"`])|;\s*(?:drop|select|delete|insert|update|exec|waitfor))", re.I)

_PROSE_FIELD_KEYS = frozenset(
    {
        "message",
        "msg",
        "body",
        "content",
        "text",
        "comment",
        "comments",
        "markdown",
        "md",
        "description",
        "desc",
        "note",
        "notes",
        "summary",
        "post",
        "reply",
        "article",
        "draft",
        "ticket",
        "chat",
        "prompt",
        "feedback",
        "question",
        "answer",
        "review",
        "bio",
        "title",
        "subject",
        "details",
        "snippet",
        "docs",
        "documentation",
    }
)
_PROSE_ROUTE_RE = re.compile(
    r"(?i)/(?:comments?|posts?|messages?|tickets?|docs?|notes?|chat|forum|wiki|issues?|articles?|blog|drafts?|support|feedback|repl(?:y|ies))\b"
)
_PROSE_CONTENT_TYPE_RE = re.compile(r"(?i)^content-type\s*:\s*text/(?:plain|markdown)\b", re.M)
_PROSE_STOPWORDS = frozenset(
    {
        "the",
        "is",
        "are",
        "was",
        "were",
        "be",
        "been",
        "to",
        "of",
        "in",
        "for",
        "on",
        "with",
        "at",
        "by",
        "about",
        "can",
        "could",
        "should",
        "would",
        "will",
        "do",
        "does",
        "did",
        "you",
        "we",
        "our",
        "your",
        "they",
        "it",
        "this",
        "that",
        "these",
        "those",
        "here",
        "how",
        "why",
        "when",
        "what",
        "if",
        "because",
        "instead",
        "please",
        "check",
        "run",
        "use",
        "using",
        "try",
        "like",
        "via",
        "not",
        "just",
        "also",
        "than",
        "after",
        "before",
        "without",
        "my",
        "a",
        "an",
        "which",
        "who",
        "only",
        "very",
        "still",
        "already",
        "then",
        "too",
        "but",
        "so",
        "have",
        "has",
        "had",
        "some",
        "any",
        "more",
        "most",
        "into",
        "over",
        "under",
        "while",
        "since",
        "once",
        "ran",
        "saw",
        "got",
        "looks",
        "seems",
        "works",
        "worked",
        "generated",
        "returns",
        "returned",
        "rows",
        "staging",
        "production",
        "clean",
    }
)
_PROSE_DOC_CONTEXT_WORDS = frozenset(
    {
        "example",
        "examples",
        "injection",
        "sqli",
        "tested",
        "testing",
        "prepared",
        "parameterized",
        "prevent",
        "vulnerability",
        "tutorial",
        "documentation",
        "docs",
        "guide",
        "audit",
        "report",
        "note",
        "avoid",
        "never",
        "careful",
        "syntax",
        "query",
        "queries",
        "migration",
        "postgres",
        "postgresql",
        "mysql",
        "sqlite",
        "sql",
        "psql",
        "database",
        "faster",
        "slow",
        "deduplication",
        "concatenate",
        "statements",
        "rejected",
        "properly",
        "classic",
        "explain",
    }
)
_SQL_KEYWORDS_FOR_PROSE = frozenset(
    {
        "select",
        "union",
        "from",
        "where",
        "and",
        "or",
        "xor",
        "drop",
        "delete",
        "insert",
        "into",
        "update",
        "set",
        "table",
        "database",
        "schema",
        "order",
        "group",
        "having",
        "limit",
        "join",
        "all",
        "distinct",
        "null",
        "true",
        "false",
        "sleep",
        "pg_sleep",
        "benchmark",
        "waitfor",
        "delay",
        "exec",
        "execute",
        "declare",
        "asc",
        "desc",
        "count",
    }
)
_SQL_CLAUSE_AFTER_RE = re.compile(r"(?i)\b(?:where|union|limit|order\s+by|group\s+by|having|join)\b|--|/\*|;")
_SQL_PRE_DELIM_RE = re.compile(r"(?:['\"`;(=,]|\*/|\bunion(?:\s+all)?)\s*$", re.I)
_FENCED_CODE_RE = re.compile(r"```[a-zA-Z0-9_-]*\s*[\s\S]*?```")
_INLINE_CODE_RE = re.compile(r"`[^`\n]{4,240}`")
_WORD_RE = re.compile(r"[A-Za-z][A-Za-z'-]{1,}")
_RAW_HTTP_START_RE = re.compile(r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE|CONNECT)\s+(.+?)(?:\s+HTTP/\d\.\d)?$", re.I)


def _check_sqli_ast(text: str) -> str | None:
    if "\\n" in text or "\\r" in text or "\\t" in text:
        text = text.replace("\\n", " ").replace("\\r", " ").replace("\\t", " ")
    if "+" in text and ("query=" in text or "body=" in text):
        text = re.sub(
            r"(\bquery=)(.*?)(?=\s+body=|\s+hdr=|$)",
            lambda m: m.group(1) + m.group(2).replace("+", " "),
            text,
        )
        if "body={" not in text and "body=[" not in text:
            text = re.sub(
                r"(\bbody=)(.*?)(?=\s+hdr=|$)",
                lambda m: m.group(1) + (m.group(2).replace("+", " ") if "=" in m.group(2) else m.group(2)),
                text,
            )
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
        if tbl in _SQL_ENGLISH_NON_TABLES:
            continue
        has_explicit_sql_cols = "*" in cols or "," in cols or "(" in cols or "@" in cols
        looks_sql_cols = has_explicit_sql_cols or len(cols.split()) <= 2
        if not looks_sql_cols:
            continue
        before_slice = text[max(0, m.start() - 24) : m.start()]
        after_slice = text[m.end() : m.end() + 48]
        has_pre_delim = bool(_SQL_PRE_DELIM_RE.search(before_slice))
        has_sql_after = bool(_SQL_CLAUSE_AFTER_RE.search(after_slice))
        looks_english_after = (
            (not has_explicit_sql_cols)
            and (not has_pre_delim)
            and nxt in {"and", "or", "to", "for", "with", "in", "that", "which", "is", "was", "it", "before", "after"}
            and not has_sql_after
        )
        if looks_english_after:
            continue
        # Require either SQL break-out/delimiter, explicit SQL projection, or trailing SQL clause
        # so plain English phrases like "select users from Germany" do not match.
        if has_pre_delim or has_explicit_sql_cols or has_sql_after:
            return "sqli:select_from"
    return None


def _prose_word_stats(text: str) -> tuple[int, int, int]:
    """Return (non_sql_prose_words, stopword_hits, doc_context_hits)."""
    words = [w.lower().strip("'-") for w in _WORD_RE.findall(text)]
    prose_words = [w for w in words if w and w not in _SQL_KEYWORDS_FOR_PROSE]
    stop_hits = sum(1 for w in prose_words if w in _PROSE_STOPWORDS)
    doc_hits = sum(1 for w in words if w in _PROSE_DOC_CONTEXT_WORDS)
    return len(prose_words), stop_hits, doc_hits


def _text_is_sql_in_natural_prose(text: str) -> bool:
    """Return True if SQL syntax in `text` is clearly embedded in natural-language prose or docs.

    Defends against prose-padding bypasses:
    - Rejects inputs starting directly with a SQL break-out token (`'`, `1'`, `; DROP`).
    - Ignores text after SQL line/block comment terminators (`--`, `/*`) when verifying
      pre-injection prose context for break-out payloads.
    """
    s = text.strip()
    if not s or _SQL_LEADING_BREAKOUT_RE.match(s):
        return False

    # 1. Fenced markdown code blocks or inline code spans accompanied by surrounding prose
    has_fenced = bool(_FENCED_CODE_RE.search(s))
    has_inline = bool(_INLINE_CODE_RE.search(s))
    if has_fenced or has_inline:
        outside = _FENCED_CODE_RE.sub(" ", s)
        outside = _INLINE_CODE_RE.sub(" ", outside)
        if not _SQL_BREAKOUT_RE.search(outside):
            p_cnt, stop_cnt, doc_cnt = _prose_word_stats(outside)
            if p_cnt >= 3 and (stop_cnt >= 1 or doc_cnt >= 1):
                return True

    # 2. Break-out SQLi syntax quoted inside prose (requires genuine prose BEFORE the break-out!)
    bm = _SQL_BREAKOUT_RE.search(s)
    if bm:
        before = s[: bm.start()]
        after_raw = s[bm.end() :]
        # Strip SQL comment decoy text when checking whether real prose preceded the quote
        b_words, b_stop, b_doc = _prose_word_stats(before)
        a_words, a_stop, a_doc = _prose_word_stats(after_raw)
        if b_words >= 4 and (b_stop >= 1 or b_doc >= 1) and (b_doc >= 1 or a_doc >= 1) and a_words >= 3 and a_stop >= 1:
            return True
        return False

    # 3. Non-breakout SQL statements/terms inside natural prose (e.g. SELECT ... FROM, UNION ALL SELECT)
    # Strip any trailing comment text before counting prose so comment padding cannot forge prose.
    uncommented = re.split(r"--|/\*", s, maxsplit=1)[0]
    p_cnt, stop_cnt, doc_cnt = _prose_word_stats(uncommented)
    return p_cnt >= 4 and stop_cnt >= 2 and (p_cnt >= 6 or doc_cnt >= 1)


def _split_raw_http_zones(raw_text: str) -> tuple[bool, str, str, str, str]:
    """Return (is_http, path, query, headers_block, body)."""
    stripped = raw_text.strip()
    if not stripped:
        return False, "", "", "", ""
    lines = stripped.splitlines()
    m = _RAW_HTTP_START_RE.match(lines[0].strip())
    if not m:
        return False, "", "", "", ""
    target = m.group(2)
    if target.lower().startswith(("http://", "https://")):
        after = target.split("://", 1)[1]
        target = "/" + after.split("/", 1)[1] if "/" in after else "/"
    if "?" in target:
        path, query = target.split("?", 1)
    else:
        path, query = target, ""

    hdr_lines: list[str] = []
    body_lines: list[str] = []
    in_body = False
    for ln in lines[1:]:
        if not in_body:
            if not ln.strip():
                in_body = True
                continue
            if ":" in ln:
                hdr_lines.append(ln)
            else:
                in_body = True
                body_lines.append(ln)
        else:
            body_lines.append(ln)
    return True, path, query, "\n".join(hdr_lines), "\n".join(body_lines).strip()


def _extract_json_string_leaves(obj: object, parent_key: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.extend(_extract_json_string_leaves(v, str(k)))
    elif isinstance(obj, list):
        for item in obj:
            out.extend(_extract_json_string_leaves(item, parent_key))
    elif isinstance(obj, str):
        out.append((parent_key.lower(), obj))
    return out


def _contains_sql_signal(text: str) -> bool:
    if _check_sqli_ast(text) is not None:
        return True
    return bool(
        re.search(
            r"(?i)(?:\bselect\b.{1,80}\bfrom\b|\bunion\b(?:\s+all)?\s+\bselect\b|\bdrop\s+table\b|\binsert\s+into\b|\bupdate\s+[a-z_]\w*\s+set\b|\bdelete\s+from\b|\b(?:create|alter|truncate)\s+table\b|\binformation_schema\b|\border\s+by\b|\bgroup\s+by\b)",
            text,
        )
    )


def _body_is_sql_in_prose(body: str, headers_block: str, path: str) -> bool:
    b = body.strip()
    if not b:
        return False

    # JSON object body: every SQL-bearing string leaf must sit in a prose key AND pass prose verification.
    if b.startswith("{") and b.endswith("}"):
        try:
            obj = json.loads(b, strict=False)
            if isinstance(obj, dict):
                leaves = _extract_json_string_leaves(obj)
                sql_leaves = [(k, v) for k, v in leaves if _contains_sql_signal(v)]
                if not sql_leaves:
                    return False
                for k, v in sql_leaves:
                    if k not in _PROSE_FIELD_KEYS:
                        return False
                    if not _text_is_sql_in_natural_prose(v):
                        return False
                return True
        except Exception:
            pass

    # Form-urlencoded body (`comment=...&title=...`)
    if "=" in b and "\n" not in b and not b.startswith("{"):
        pairs = urllib.parse.parse_qsl(b, keep_blank_values=True)
        if pairs:
            sql_pairs = [(k.lower(), v) for k, v in pairs if _contains_sql_signal(v)]
            if sql_pairs:
                for k, v in sql_pairs:
                    if k not in _PROSE_FIELD_KEYS:
                        return False
                    if not _text_is_sql_in_natural_prose(v):
                        return False
                return True

    # Plain-text / markdown HTTP body or known prose route
    if _PROSE_CONTENT_TYPE_RE.search(headers_block) or _PROSE_ROUTE_RE.search(path):
        return _contains_sql_signal(b) and _text_is_sql_in_natural_prose(b)

    return False


def _has_non_sql_exploit(canonical_text: str) -> bool:
    if _check_xss_ast(canonical_text):
        return True
    if _check_cmdi_ast(canonical_text):
        return True
    if _check_traversal_lfi_ast(canonical_text):
        return True
    if _SSTI_JNDI_RE.search(canonical_text):
        return True
    if _XXE_RE.search(canonical_text):
        return True
    if _NOSQL_RE.search(canonical_text):
        return True
    if _LDAP_RE.search(canonical_text):
        return True
    if _SSRF_URL_RE.search(canonical_text):
        return True
    if _CRLF_SPLIT_RE.search(canonical_text):
        return True
    if _PROTO_POLLUTION_RE.search(canonical_text):
        return True
    return False


def _query_is_non_breakout_search_prose(query: str) -> bool:
    """Allow natural-language SQL questions in explicit search parameters only when zero break-out syntax exists."""
    if not query:
        return False
    pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
    if not pairs:
        return False
    sql_pairs = [(k.lower(), v) for k, v in pairs if _contains_sql_signal(v)]
    if not sql_pairs:
        return False
    for k, v in sql_pairs:
        if k not in _SEARCH_QUERY_KEYS:
            return False
        if _SQL_BREAKOUT_RE.search(v) or _SQL_LEADING_BREAKOUT_RE.match(v):
            return False
        if not _text_is_sql_in_natural_prose(v):
            return False
    return True


def is_sql_in_prose_context(
    canonical_text: str,
    raw_text: str = "",
    *,
    route_expected_prose: bool = False,
) -> bool:
    """Return True iff SQL content appears strictly inside benign prose/docs context.

    Never returns True when:
    - Any non-SQL exploit vector (XSS, CMDi, LFI, SSTI, XXE, NoSQL, LDAP, SSRF, CRLF) matches.
    - SQL injection syntax appears in HTTP URL path, headers, or non-search query parameters.
    """
    if _has_non_sql_exploit(canonical_text):
        return False

    src = raw_text.strip() if raw_text else canonical_text.strip()
    is_http, path, query, headers_block, body = _split_raw_http_zones(src)

    if is_http:
        dec_path = urllib.parse.unquote(urllib.parse.unquote(path))
        dec_query = urllib.parse.unquote_plus(urllib.parse.unquote_plus(query))
        if _check_sqli_ast(dec_path) or _check_sqli_ast(headers_block):
            return False
        query_has_sql = _contains_sql_signal(dec_query)
        if query_has_sql:
            if not _query_is_non_breakout_search_prose(query):
                return False
            if not body:
                return True
        if route_expected_prose:
            return True
        return _body_is_sql_in_prose(body, headers_block, path)

    # Canonicalized HTTP without raw_text
    if canonical_text.startswith("method=") or " method=" in canonical_text:
        pm = re.search(r"\bpath=(.*?)(?=\s+query=|\s+body=|\s+hdr=|$)", canonical_text)
        qm = re.search(r"\bquery=(.*?)(?=\s+body=|\s+hdr=|$)", canonical_text)
        bm = re.search(r"\bbody=(.*?)(?=\s+hdr=|$)", canonical_text)
        hm = re.search(r"\bhdr=(.*)$", canonical_text)
        p_str = pm.group(1) if pm else ""
        q_str = qm.group(1) if qm else ""
        b_str = bm.group(1) if bm else ""
        h_str = hm.group(1) if hm else ""
        if _check_sqli_ast(p_str) or _check_sqli_ast(h_str):
            return False
        if q_str and _contains_sql_signal(q_str):
            if not _query_is_non_breakout_search_prose(q_str):
                return False
            if not b_str:
                return True
        if route_expected_prose:
            return True
        if b_str:
            return _body_is_sql_in_prose(b_str, h_str, p_str)
        return False

    # Structured non-HTTP telemetry (CloudTrail / eBPF / auditd / MCP) is never prose
    if any(k in canonical_text for k in ("op=", "bin=", "cmd=", "type=EXECVE", "type=SYSCALL")):
        return False

    if route_expected_prose:
        return True
    return _contains_sql_signal(src) and _text_is_sql_in_natural_prose(src)


# ---------------------------------------------------------------------------
# 2. HTML5 / JavaScript Executable Sink Lexer (XSS)
# ---------------------------------------------------------------------------
_XSS_SCRIPT_TAG_RE = re.compile(r"(?i)<\s*/?\s*script\b[^>]*>")
_XSS_EVENT_HANDLER_RE = re.compile(
    r"(?i)(?:<[a-z!/][^>]{0,240}[\s/]|[\s/]['\"]?\s*)on(?:error|load|click|dblclick|mouseover|mouseenter|mousemove|focus|focusin|blur|submit|toggle|animationstart|animationend|transitionend|pointerover|pointerenter|beforeinput|auxclick|contextmenu|copy|cut|paste|pageshow|hashchange|popstate|start|finish|begin|afterscriptexecute|beforescriptexecute|wheel|auxclick|resize|scroll)\s*=\s*['\"`]?[a-zA-Z0-9_$\(\[\\`]"
)
_XSS_ACTIVE_TAG_ATTR_RE = re.compile(
    r"(?i)<\s*(?:iframe|svg|object|embed|math|img|body|video|audio|details|marquee|input|form|meta|link|style|base|animate|set|isindex|keygen)\b[^>]{0,240}(?:\bon[a-z]+\s*=|\b(?:src|href|xlink:href|formaction|action|data|srcdoc|background|poster)\s*=\s*['\"`]?\s*(?:javascript:|vbscript:|data:text/html|//|http)|<script|expression\s*\()"
)
_XSS_JS_URI_RE = re.compile(
    r"(?i)(?:javascript|vbscript)\s*:\s*(?://[^\n]*\n\s*|/\*.*?\*/\s*)?(?:[a-zA-Z_$][\w$.]*\s*\(|void\s*\(|new\s+\w+|window\.|document\.|location\.|top\.|parent\.|self\.|this\.|throw\b|import\s*\(|[`'\"])"
)
_XSS_DATA_HTML_RE = re.compile(r"(?i)data\s*:\s*text/html(?:\s*;\s*base64)?\s*,")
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
    r"(?i)(?:/etc/(?:passwd|shadow|hosts|issue)|/proc/self/|/windows/(?:win\.ini|system32)|\\windows\\win\.ini|boot\.ini|web\.config|(?:/|^)\.env(?:\.[a-z0-9_-]+)?(?:\b|$)|\.htpasswd|\.git/(?:config|HEAD)|\.aws/credentials|\.ssh/(?:id_rsa|authorized_keys)|wp-config\.php(?:\.bak)?|file://|php://(?:filter|input|expect)|expect://|phar://|zip://)"
)
_PARAM_TRAVERSAL_RE = re.compile(r"(?i)(?:\.\./|\.\.\\|%2e%2e|%252e%252e|\.\.%2f|\.\.%5c)")
_BAD_UTF8_LFI_RE = re.compile(r"(?i)<bad_utf8>.*?(?:etc|passwd|shadow|win\.ini|boot\.ini|proc|windows)")
_PADDING_EVASION_RE = re.compile(r"<rep:(\d+)>")


def _check_traversal_lfi_ast(text: str) -> str | None:
    if _SENSITIVE_LFI_RE.search(text):
        return "lfi:sensitive_file_or_wrapper"
    if _BAD_UTF8_LFI_RE.search(text):
        return "lfi:overlong_utf8_traversal"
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


def verify_http_syntax(
    canonical_text: str,
    *,
    raw_text: str = "",
    route_expected_prose: bool = False,
) -> SyntaxVerdict:
    """Run deterministic inline syntax verification on normalized HTTP payloads."""
    hits: list[str] = []

    sqli = _check_sqli_ast(canonical_text)
    if sqli and not is_sql_in_prose_context(
        canonical_text,
        raw_text=raw_text,
        route_expected_prose=route_expected_prose,
    ):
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

    conf = min(0.99, 0.85 + 0.07 * (len(hits) - 1))
    return SyntaxVerdict(
        is_exploit=True,
        is_auto_blockable=True,
        vectors=tuple(hits),
        confidence=conf,
        evidence=",".join(hits[:4]),
    )

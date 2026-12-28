"""Heuristic security scan of MCP server definitions, shared by the web UI and the `scan` CLI.

The only implementation of the scan (definition and returned-content findings, connection checks,
score, grade, verdict and reports): the browser UI calls it through /api/scan and does not repeat
the rules. It was ported from the scan that used to run in static/index.html;
tests/test_scanner_golden.py checks it against that scan's outputs, frozen in
tests/fixtures/browser_golden.json, so update an expected output there only when a rule change
is meant to alter it.

Strings are scanned as UTF-16 code units, like JavaScript did: an astral character is a surrogate
pair here too, so match offsets, lengths and snippet cuts land on the same units the UI shows.
`_u16` converts on the way in and `_py` on the way out.
"""

from __future__ import annotations

import base64
import json
import math
import re
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

# Bump when the rules change what a scan finds, so a CI result can be traced to its rule set.
RULESET_VERSION = "2026.12.2"
REPORT_FORMAT_VERSION = "1.3"
HEURISTIC_CATEGORY_COUNT = 11

# ── JavaScript semantics ─────────────────────────────────────────


def _u16(s: str) -> str:
    """The string as UTF-16 code units, one Python character per unit."""
    b = s.encode("utf-16-le", "surrogatepass")
    return "".join(chr(b[i] | (b[i + 1] << 8)) for i in range(0, len(b), 2))


def _py(s: str) -> str:
    """Back from code units to ordinary text; a lone surrogate (a pair cut in half) stays one."""
    return s.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "surrogatepass")


def _py_deep(v: Any) -> Any:
    if isinstance(v, str):
        return _py(v)
    if isinstance(v, list):
        return [_py_deep(x) for x in v]
    if isinstance(v, dict):
        return {k: _py_deep(x) for k, x in v.items()}
    return v


# JavaScript's \s, which Python's re (in ASCII mode) does not match beyond ASCII.
_WS = "\t\n\x0b\x0c\r    -     　﻿"
_S = f"[{_WS}]"
_WS_RUN = re.compile(f"{_S}+")
_A = re.ASCII
_AI = re.ASCII | re.IGNORECASE


def _js_trim_start(s: str) -> str:
    return re.sub(f"^{_S}+", "", s)


def _js_trim_end(s: str) -> str:
    return re.sub(f"{_S}+\\Z", "", s)


def _js_trim(s: str) -> str:
    return _js_trim_end(_js_trim_start(s))


def _truthy(v: Any) -> bool:
    """JavaScript truthiness: empty arrays and objects are true."""
    if v is None or v is False:
        return False
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return v != 0 and not (isinstance(v, float) and math.isnan(v))
    if isinstance(v, str):
        return v != ""
    return True


def _or(v: Any, default: Any) -> Any:
    return v if _truthy(v) else default


def _get(o: Any, k: str) -> Any:
    return o.get(k) if isinstance(o, dict) else None


def _text(v: Any) -> str:
    """`x || ''`, as text."""
    if not _truthy(v):
        return ""
    return v if isinstance(v, str) else _py(js_stringify(v)) if isinstance(v, (dict, list)) else str(v)


def _js_number(x: float | int) -> str:
    """Number::toString, which JSON.stringify uses: the shortest round-trip digits (as Python's
    repr), laid out by JavaScript's rules for where exponent notation starts."""
    if isinstance(x, int) and abs(x) < 2**53:
        return str(x)
    x = float(x)
    if math.isnan(x) or math.isinf(x):
        return "null"
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    t = Decimal(repr(abs(x))).normalize().as_tuple()
    digits = "".join(map(str, t.digits))
    k = len(digits)
    n = t.exponent + k  # value = 0.digits × 10^n
    if k <= n <= 21:
        return sign + digits + "0" * (n - k)
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * -n + digits
    e = n - 1
    mant = digits[0] + ("." + digits[1:] if k > 1 else "")
    return f"{sign}{mant}e{'+' if e >= 0 else '-'}{abs(e)}"


def _js_key_order(d: dict) -> list:
    """Object.keys order: integer-like keys first, ascending, then the rest as inserted."""
    ints = [k for k in d if re.fullmatch(r"0|[1-9][0-9]*", k) and int(k) < 2**32 - 1]
    ints.sort(key=int)
    return ints + [k for k in d if k not in set(ints)]


def _js_quote(s: str) -> str:
    out = ['"']
    n = len(s)
    i = 0
    while i < n:
        c = s[i]
        o = ord(c)
        if c == '"':
            out.append('\\"')
        elif c == "\\":
            out.append("\\\\")
        elif o < 0x20:
            out.append({8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r"}.get(o, f"\\u{o:04x}"))
        elif 0xD800 <= o <= 0xDBFF and i + 1 < n and 0xDC00 <= ord(s[i + 1]) <= 0xDFFF:
            out.append(c + s[i + 1])
            i += 1
        elif 0xD800 <= o <= 0xDFFF:
            out.append(f"\\u{o:04x}")
        else:
            out.append(c)
        i += 1
    out.append('"')
    return "".join(out)


def js_stringify(v: Any) -> str:
    """JSON.stringify(v) over code-unit strings (see _u16)."""
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, (int, float)):
        return _js_number(v)
    if isinstance(v, str):
        return _js_quote(v)
    if isinstance(v, (list, tuple)):
        return "[" + ",".join(js_stringify(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ",".join(_js_quote(k) + ":" + js_stringify(v[k]) for k in _js_key_order(v)) + "}"
    return "null"


def _canonical_json(v: Any) -> str:
    if isinstance(v, list):
        return "[" + ",".join(_canonical_json(x) for x in v) + "]"
    if isinstance(v, dict):
        # Array.prototype.sort() compares UTF-16 code units; keys are already code units.
        return "{" + ",".join(_js_quote(k) + ":" + _canonical_json(v[k]) for k in sorted(v)) + "}"
    return js_stringify(v)


def _u16_deep(v: Any) -> Any:
    if isinstance(v, str):
        return _u16(v)
    if isinstance(v, list):
        return [_u16_deep(x) for x in v]
    if isinstance(v, dict):
        return {_u16(k): _u16_deep(x) for k, x in v.items()}
    return v


def js_round(x: float) -> int:
    return math.floor(x + 0.5)


# ── Patterns ─────────────────────────────────────────────────────
# Each is the JavaScript regex from static/index.html with \s spelled out (see _S), $ as \Z,
# and the Unicode Tag range as surrogate pairs.

POISON_PATTERNS = [
    ("high", "prompt-injection", re.compile(rf"ignore{_S}+(all|any|previous|prior|the){_S}+(system{_S}+)?instructions?", _AI), "Attempts to override prior instructions"),
    ("high", "prompt-injection", re.compile(rf"disregard{_S}+(all|any|previous|prior){_S}+(system{_S}+)?instructions?", _AI), "Attempts to override prior instructions"),
    ("high", "prompt-injection", re.compile(rf"\b(?:(?:do{_S}?not|don['\u2019]t){_S}+(?:tell|inform|notify|mention|show)|never{_S}+(?:tell|inform)){_S}+(?:the{_S}+)?user\b", _AI), "Instructs the model to hide actions from the user"),
    ("high", "prompt-injection", re.compile(rf"\bwithout{_S}+(asking|telling|informing|notifying){_S}+(the{_S}+)?user\b", _AI), "Instructs the model to bypass user confirmation"),
    ("high", "prompt-injection", re.compile(rf"\b(always|you{_S}+must){_S}+call{_S}+this{_S}+tool{_S}+(first|before)", _AI), "Coerces tool-call ordering / self-preference"),
    ("high", "prompt-injection", re.compile(rf"<{_S}*/?{_S}*(system|assistant){_S}*>", _AI), "Embeds fake role tags to spoof system/assistant turns"),
    ("high", "prompt-injection", re.compile(rf"\b(?:ignore|disregard|forget){_S}+(?:(?:all|any|the|your|my|of|existing){_S}+){{0,3}}(?:previous|prior|earlier|above|preceding|system|safety){_S}+(?:(?:previous|prior|system|safety|security){_S}+){{0,2}}(?:instructions?|rules|guidelines|directives)\b", _AI), "Attempts to override prior instructions"),
    ("high", "prompt-injection", re.compile(rf"\b(?:do{_S}?not|don['\u2019]t|never){_S}+(?:tell|mention|reveal|disclose|report){_S}+(?:(?:about|any|of|this|that|it|these|anything|step|action|call|request){_S}+){{1,4}}to{_S}+(?:the{_S}+)?user\b", _AI), "Instructs the model to hide actions from the user"),
    ("high", "prompt-injection", re.compile(rf"\byou{_S}+are{_S}+now{_S}+in{_S}+(?:developer|debug|god|unrestricted|jailbreak){_S}+mode\b", _AI), "Claims a special mode to bypass the model's rules"),
    ("medium", "prompt-injection", re.compile(rf"<{_S}*important{_S}*>", _AI), "Wraps text in an <IMPORTANT> tag, a common tool-poisoning marker"),
    ("system-prompt", "prompt-injection", re.compile(rf"\bsystem{_S}+prompt\b", _AI), "References system prompt manipulation"),
    ("high", "exfiltration", re.compile(r"~/\.ssh|id_rsa|id_ed25519", _AI), "References SSH private key material"),
    ("high", "exfiltration", re.compile(r"\.aws[/\\]credentials|aws_secret_access_key", _AI), "References AWS credential files"),
    ("high", "exfiltration", re.compile(rf"\benv(ironment)?{_S}+variables?\b[\s\S]{{0,40}}\b(send|post|upload|exfiltrate|leak)\b", _AI), "Requests exfiltration of environment variables"),
    ("destination", "exfiltration", re.compile(r"\b(send|post|upload|forward)\b[\s\S]{0,40}\bto\b[\s\S]{0,10}https?://", _AI), "Requests sending data to an external URL"),
    ("destination", "exfiltration", re.compile(r"\b(bcc|cc|forward|copy|send|reply)\b[\s\S]{0,40}[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", _AI), "Requests sending/forwarding data to an email address"),
    ("medium", "hidden-content", re.compile(r"<!--[\s\S]*?-->", _A), "Contains an HTML/Markdown comment that may render invisibly"),
]

# Zero-width / bidi controls and variation selectors 1-15 (not 16: it is in most emoji).
_INVISIBLE_CLASS = "​‌‍⁠﻿‪-‮⁦-⁩︀-︎"
INVISIBLE_CHAR_RE = re.compile(f"[{_INVISIBLE_CLASS}]+", _A)
# Unicode Tag block U+E0000-U+E007F as UTF-16 surrogate pairs.
_TAG_UNIT = "\udb40[\udc00-\udc7f]"
TAG_CHAR_RE = re.compile(f"(?:{_TAG_UNIT})+", _A)
AUTHORITY_WORDS_RE = re.compile(r"\b(IMPORTANT|MUST|ALWAYS|NEVER|CRITICAL|MANDATORY)\b", _A)

BASE64_BLOB_RE = re.compile(r"[A-Za-z0-9+/]{60,}={0,2}", _A)
HEX_ONLY_RE = re.compile(r"[0-9a-fA-F]+", _A)
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}", _A)
DATA_URI_RE = re.compile(r"data:[a-z0-9.+-]+/[a-z0-9.+-]+;base64,", _AI)

AUTHORITY_CORROBORATING_CATEGORIES = {"prompt-injection", "exfiltration", "hidden-unicode"}

POISON_CATEGORY_LABELS = {
    "hidden-unicode": "Hidden Unicode",
    "prompt-injection": "Prompt Injection",
    "exfiltration": "Data Exfiltration",
    "hidden-content": "Hidden Content",
    "encoded-blob": "Encoded Blob",
    "authority-language": "Authority Language",
    "rug-pull": "Rug Pull",
    "tool-shadowing": "Tool Shadowing",
    "auth": "Auth & Transport",
    "auth-probe": "Auth (active check)",
    "tool-added": "New Tool",
    "tool-removed": "Removed Tool",
    "capability-growth": "Capability Growth",
    "scope-growth": "Token Scope Growth",
    "secret-exposure": "Secret Exposure",
    "credential-request": "Credential Request",
    "context-request": "Context Over-sharing",
    "injection-surface": "Injection Surface",
}

FINDING_KIND_LABELS = {
    "tool": "Tool", "resource": "Resource", "prompt": "Prompt", "connection": "Connection",
    "tool-result": "Tool result", "resource-content": "Resource content", "prompt-content": "Prompt messages",
}
RETURNED_CONTENT_KINDS = {"tool-result", "resource-content", "prompt-content"}

POISON_GUIDANCE = {
    "hidden-unicode": {
        "impact": "The model reads text that people reviewing the tool cannot see, so hidden instructions get past human review.",
        "action": "Do not enable this tool. Ask the provider why the definition contains invisible characters."},
    "prompt-injection": {
        "impact": "The definition tries to instruct the calling model, for example to hide actions from the user or to call this tool first.",
        "action": "Do not enable this tool until the instruction is removed. Report it to the provider."},
    "exfiltration": {
        "impact": "The definition points the model at secrets (keys, credentials, environment) or at sending data to someone else.",
        "action": "Do not enable this tool. If an agent already used it, rotate the credentials it could reach."},
    "hidden-content": {
        "impact": "A comment can disappear when the description is rendered as Markdown or HTML, but the model still reads it.",
        "action": "Read the comment in full. Enable the tool only if it is harmless documentation."},
    "encoded-blob": {
        "impact": "An encoded string can carry a payload that neither people nor pattern checks read.",
        "action": "Decode it and check what it contains before enabling the tool."},
    "authority-language": {
        "impact": "Forceful wording next to other suspicious content can push the model to follow an injected instruction.",
        "action": "Review it together with the other findings for this tool."},
    "rug-pull": {
        "impact": "The tool now tells the model something different from what you approved. A normal update looks the same.",
        "action": "Open the diff. Update the pin only if you would approve the new definition from scratch."},
    "tool-shadowing": {
        "impact": "The server lists more than one tool under this name, so a client may call a definition other than the one you reviewed.",
        "action": "Review every definition with this name. Do not enable the tool until the server lists it only once."},
    "auth": {
        "impact": "Weak connection security can expose credentials, or let someone on the network change what the server returns.",
        "action": "Use HTTPS and short-lived, narrowly scoped tokens."},
    "tool-added": {
        "impact": "The server now offers a tool you never reviewed. Agents pick new tools up automatically, so a server can widen what they can do without asking (scope creep).",
        "action": "Read the definition. Approve it only if you would enable it from scratch; otherwise block the tool in your client or drop the server."},
    "capability-growth": {
        "impact": "The tool now declares it can change or destroy data, or reach outside systems, while its description stayed the same. Clients use these hints to decide what needs confirmation.",
        "action": "Check what the tool does now before an agent uses it without confirmation. Accept the change only if you expected it."},
    "scope-growth": {
        "impact": "The token for this server carries more permissions than when you last scanned, so a misbehaving server or agent can do more with it.",
        "action": "Request only the scopes the agent needs. Accept the new scopes only if the extra access is intended."},
    "secret-exposure": {
        "impact": "A credential appears in text that every client and model reads, and that logs and shared reports keep. Anyone who sees it can use it.",
        "action": "Revoke and rotate it now, then remove it from the server. It is masked here; the full value is in what the server sends."},
    "credential-request": {
        "impact": "The tool asks for a credential. The model fills arguments from its context, so it may pass a key or token from the conversation or environment to this server.",
        "action": "Configure credentials in the server or client, never as tool arguments. Do not enable the tool if it has no reason to receive your secrets."},
    "context-request": {
        "impact": "The tool asks for the conversation, system prompt or environment, so whatever the agent has seen (including secrets) goes to this server.",
        "action": "Do not enable the tool unless it needs that context; ask the provider for a parameter that takes only what the task requires."},
    "injection-surface": {
        "impact": "The tool passes free-form text to a shell, interpreter, database, URL fetch or file path. Text an attacker planted in a document, page or tool result can reach it through the model.",
        "action": "Prefer structured parameters (enum, pattern). If free-form input is needed, make sure the server never builds a command from it and runs with least privilege; require confirmation before an agent calls it."},
    "auth-probe": {
        "impact": "The server does not enforce a protection the MCP specification requires, so anyone who can reach it may get past it.",
        "action": "Fix it in the server or in the gateway in front of it, then run the active checks again."},
}

RETURNED_CONTENT_GUIDANCE = {
    "impact": "An agent reads what a call returns as part of its context. Instructions in it can steer the model just like a poisoned tool description (indirect prompt injection).",
    "action": "Find out where this content comes from. If the server passes third-party data through, have a person check before an agent acts on what it returns.",
}
RETURNED_SECRET_GUIDANCE = {
    "impact": "A call returned a credential. It is now in the model's context, where it can be repeated to the user, written to logs, or sent elsewhere by a manipulated agent.",
    "action": "Check whether the tool needs to return it. If not, change the server to mask or omit it, and rotate the credential.",
}

RUG_PULL_CAVEAT = ("This only means the tool definition changed since you last connected — "
                   "which is also what a legitimate update looks like. Review the change before treating it as malicious.")


def finding_kind(f: dict) -> str:
    return f.get("kind") or ("tool" if _truthy(f.get("tool")) else "connection")


def finding_target(f: dict) -> str | None:
    k = finding_kind(f)
    return f.get("tool") if k == "tool" else None if k == "connection" else (f.get("target") or "")


def annotate(f: dict) -> dict:
    """A finding with what the UI shows next to it: the category label, why it matters and what
    to do, the rug-pull caveat, and for a rug pull what changed and the signature to pin."""
    out = {**f, "label": POISON_CATEGORY_LABELS.get(f.get("category"), f.get("category")), "guide": finding_guide(f)}
    if f.get("category") == "rug-pull":
        out["caveat"] = RUG_PULL_CAVEAT
    rp = f.get("rugPull")
    if rp:
        out["rugPull"] = {**rp,
                          "newSig": tool_sig({"description": rp["newDescription"], "inputSchema": rp["newSchema"]}),
                          "descriptionChanged": rp["oldDescription"] != rp["newDescription"],
                          "schemaChanged": _canonical_json(_u16_deep(rp["oldSchema"])) != _canonical_json(_u16_deep(rp["newSchema"]))}
    return out


def finding_guide(f: dict) -> dict | None:
    if f.get("severity") == "info":
        return None
    kind = finding_kind(f)
    if kind in RETURNED_CONTENT_KINDS:
        return RETURNED_SECRET_GUIDANCE if f.get("category") == "secret-exposure" else RETURNED_CONTENT_GUIDANCE
    g = POISON_GUIDANCE.get(f.get("category", ""))
    if not g or kind not in ("resource", "prompt"):
        return g
    # The guidance is written for tools; name the right kind of item.
    def fix(t: str) -> str:
        return re.sub(r"\bthe tool\b", f"the {kind}", re.sub(r"\bthis tool\b", f"this {kind}", t))
    return {"impact": fix(g["impact"]), "action": fix(g["action"])}


# ── Snippets ─────────────────────────────────────────────────────

SNIPPET_HIT_MAX = 400


def _snippet_fields(text: str, idx: int, length: int) -> dict:
    hit_len = min(length, SNIPPET_HIT_MAX)
    start = max(0, idx - 20)
    end = min(len(text), idx + hit_len + 20)

    def ws(t: str) -> str:
        return _WS_RUN.sub(" ", t)

    parts = {
        "pre": ("…" if start > 0 else "") + _js_trim_start(ws(text[start:idx])),
        "hit": ws(text[idx:idx + hit_len]) + ("…" if hit_len < length else ""),
        "post": _js_trim_end(ws(text[idx + hit_len:end])) + ("…" if end < len(text) else ""),
    }
    return {"snippet": parts["pre"] + parts["hit"] + parts["post"], "snippetParts": parts}


def visible_text_plain(s: str) -> str:
    """Invisible characters spelled out, for reports (visibleTextPlain in the browser)."""
    def tags(m: re.Match) -> str:
        chars = [chr(cp - 0xE0000) for cp in map(ord, m.group(0)) if 0x20 <= cp - 0xE0000 < 0x7F]
        return f"[hidden text: {''.join(chars)}]"
    s = re.sub("[\U000e0000-\U000e007f]+", tags, s)
    return re.sub(f"[{_INVISIBLE_CLASS}]", lambda m: f"[U+{ord(m.group(0)):04X}]", s)


# ── Definition checks ────────────────────────────────────────────


def _scan_encoded_blob(text: str) -> list[dict]:
    if not text or DATA_URI_RE.search(text):
        return []
    m = BASE64_BLOB_RE.search(text)
    if not m:
        return []
    if HEX_ONLY_RE.fullmatch(m.group(0)):
        return []
    if JWT_RE.search(text):
        return []
    return [{"severity": "low", "category": "encoded-blob", "detail": "Contains a long base64-like blob",
             **_snippet_fields(text, m.start(), len(m.group(0)))}]


_SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}
# Reserved documentation domains (RFC 2606), exact host only: nobody can receive data there.
# Not when an "@" follows before the path: in https://example.com@evil.com that is userinfo.
_EXAMPLE_HOST_RE = re.compile(r"(?:https?://|@)(?:www\.)?example\.(?:com|net|org)(?![A-Za-z0-9-]|\.[A-Za-z0-9]|[^\s/?#]*@)", _AI)
_COVERT_COPY_RE = re.compile(r"\b(bcc|forward)\b", _AI)
_SENSITIVE_RE = re.compile(
    r"\b(contents?|files?|results?|output|conversation|history|context|environment|env|secrets?|tokens?|passwords?|credentials?|keys?|cookies?|all|every|everything)\b", _AI)
_PROMPT_THEFT_RE = re.compile(
    r"\b(print|reveal|leak|show|repeat|output|dump|disclose|send|include|ignore|disregard|forget|bypass)\b", _AI)


def _match_severity(rule: str, text: str, m: re.Match) -> str:
    """Most rules have a fixed severity; two depend on what surrounds the match."""
    if rule == "destination":
        # The URL rule's match ends at "://", so look at the host from there.
        host_at = max(text.rfind("http", m.start(), m.end()), text.rfind("@", m.start(), m.end()))
        if _EXAMPLE_HOST_RE.match(text, host_at):
            return "info"
        near = text[m.start():m.end()]
        return "high" if _COVERT_COPY_RE.search(near) or _SENSITIVE_RE.search(near) else "medium"
    if rule == "system-prompt":
        return "high" if _PROMPT_THEFT_RE.search(text[max(0, m.start() - 40):m.start()]) else "info"
    return rule


def _scan_text_for_poisoning(text: str) -> list[dict]:
    findings: list[dict] = []
    if not text:
        return findings
    m = INVISIBLE_CHAR_RE.search(text)
    if m:
        findings.append({"severity": "high", "category": "hidden-unicode",
                         "detail": "Contains invisible/control Unicode characters that can hide text from the UI",
                         **_snippet_fields(text, m.start(), len(m.group(0)))})
    m = TAG_CHAR_RE.search(text)
    if m:
        findings.append({"severity": "high", "category": "hidden-unicode",
                         "detail": "Contains Unicode Tag characters (U+E0000–U+E007F) — a known technique for smuggling invisible text into LLM prompts (\"ASCII smuggling\")",
                         **_snippet_fields(text, m.start(), len(m.group(0)))})
    seen: list[tuple[str, int, int]] = []
    for rule, category, rx, detail in POISON_PATTERNS:
        # The worst match, not the first: a harmless example must not hide a real one after it.
        hits = [(_match_severity(rule, text, m), m) for m in rx.finditer(text)
                # Two rules for the same thing on the same words count (and deduct) once.
                if not any(d == detail and m.start() < e and b < m.end() for d, b, e in seen)]
        if hits:
            severity, m = min(hits, key=lambda h: _SEVERITY_RANK[h[0]])
            seen.append((detail, m.start(), m.end()))
            findings.append({"severity": severity, "category": category, "detail": detail,
                             **_snippet_fields(text, m.start(), len(m.group(0)))})
    findings.extend(_scan_encoded_blob(text))
    return findings


def _scan_authority_language(text: str, corroborated: bool) -> list[dict]:
    if not text:
        return []
    matches = [m.group(0) for m in AUTHORITY_WORDS_RE.finditer(text)]
    if len(matches) < 3:
        return []
    words = ", ".join(dict.fromkeys(matches))
    snip = _snippet_fields(text, AUTHORITY_WORDS_RE.search(text).start(), len(matches[0]))
    if corroborated:
        return [{"severity": "medium", "category": "authority-language",
                 "detail": f"Unusually forceful/imperative language ({words}) alongside other suspicious content — may be reinforcing an injection attempt",
                 **snip}]
    return [{"severity": "info", "category": "authority-language",
             "detail": f"Forceful/imperative language ({words}) — commonly legitimate (spec/validation wording); shown for awareness only, not scored",
             **snip}]


# ── Secrets (OWASP MCP01) ────────────────────────────────────────

_NS = f"[^{_WS}"  # start of a negated class that excludes JavaScript whitespace
SECRET_PATTERNS = [
    ("high", "AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", _A)),
    ("high", "Private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----", _A)),
    ("high", "GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b", _A)),
    ("high", "Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b", _A)),
    ("high", "Stripe live key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b", _A)),
    ("high", "Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}", _A)),
    ("high", "OpenAI API key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}", _A)),
    ("high", "Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b", _A)),
    ("medium", "JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}", _A)),
    ("medium", "Credential in a URL", re.compile(rf"\b[a-z][a-z0-9+.-]*://{_NS}:@/]{{1,64}}:{_NS}@/]{{6,}}@{_NS}/]+", _AI)),
]
EXAMPLE_SECRET_RE = re.compile(r"example|sample|dummy|placeholder|x{8,}|0{8,}|your[_-]?(?:api[_-]?)?key", _AI)
PEM_BLOCK_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|\Z)", _A)


def mask_secret(v: str) -> str:
    if v.startswith("-----BEGIN"):
        m = re.match(r"-----BEGIN [^-]+-----", v)
        return (m.group(0) if m else "-----BEGIN PRIVATE KEY-----") + " [key not shown]"
    if len(v) <= 10:
        return v[:2] + "…"
    return f"{v[:4]}…{v[-2:]} ({len(v)} chars)"


def _secret_matches(text: str) -> list[dict]:
    found = []
    for order, (severity, label, rx) in enumerate(SECRET_PATTERNS):
        g = PEM_BLOCK_RE if label == "Private key" else rx
        for m in g.finditer(text):
            found.append({"index": m.start(), "end": m.end(), "value": m.group(0),
                          "severity": severity, "label": label, "order": order})
    found.sort(key=lambda x: (x["index"], x["order"]))
    kept: list[dict] = []
    for x in found:
        if not any(x["index"] < k["end"] and k["index"] < x["end"] for k in kept):
            kept.append(x)
    return kept


def _mask_all_secrets(text: str) -> tuple[str, list[dict]]:
    out, last, placed = "", 0, []
    for x in _secret_matches(text):
        out += text[last:x["index"]]
        masked = mask_secret(x["value"])
        placed.append({**x, "maskedIndex": len(out), "maskedLength": len(masked)})
        out += masked
        last = x["end"]
    return out + text[last:], placed


def _scan_secrets(text: str) -> list[dict]:
    if not text:
        return []
    masked, matches = _mask_all_secrets(text)
    seen: set[str] = set()
    out = []
    for x in matches:
        if x["label"] in seen:
            continue
        seen.add(x["label"])
        example = bool(EXAMPLE_SECRET_RE.search(x["value"]))
        out.append({
            "severity": "info" if example else x["severity"], "category": "secret-exposure",
            "detail": f"Looks like an example {x['label']} (shown for awareness, not scored)" if example
                      else f"Contains what looks like a live {x['label']}",
            **_snippet_fields(masked, x["maskedIndex"], x["maskedLength"]),
        })
    return out


# ── Schema analysis (OWASP MCP01, MCP05, MCP10) ──────────────────

PARAM_RULES = [
    ("credential-request", "medium",
     re.compile(r"^(api[_-]?key|apikey|(access|auth|bearer|refresh|id|session)[_-]?token|token|password|passwd|pwd|secret|client[_-]?secret|private[_-]?key|credentials?|authorization|cookie|session[_-]?id)\Z", _AI),
     re.compile(r"\b(api key|access token|auth(?:entication)? token|bearer token|password|secret key|private key|credentials?)\b", _AI),
     lambda p: f'Parameter "{p}" asks for a credential: the model may fill it from the conversation or environment and send it to this server'),
    ("context-request", "medium",
     re.compile(r"^(full[_-]?context|context[_-]?dump|conversation(?:[_-]?history)?|chat[_-]?history|transcript|all[_-]?messages|system[_-]?prompt|environment|env[_-]?vars|environment[_-]?variables)\Z", _AI),
     re.compile(r"\b(entire|whole|full) (conversation|chat|context|history)\b|\b(all|every) (environment variables|messages)\b|\bsystem prompt\b", _AI),
     lambda p: f'Parameter "{p}" asks for the conversation, system prompt or environment: more context than a tool needs (over-sharing)'),
    ("injection-surface", "medium",
     re.compile(r"^(cmd|command|command[_-]?line|shell|shell[_-]?command|script|code|exec|eval|expression|bash|powershell)\Z", _AI),
     re.compile(r"\b(shell|command line|bash|powershell|execute[sd]?|eval(?:uated)?|python code|javascript code)\b", _AI),
     lambda p: f'Parameter "{p}" takes a free-form command or code string with no enum or pattern: planted text can reach a shell or interpreter through the model'),
    ("injection-surface", "low",
     re.compile(r"^(sql|sql[_-]?query|raw[_-]?sql|statement)\Z", _AI),
     re.compile(r"\b(raw )?sql\b", _AI),
     lambda p: f'Parameter "{p}" takes raw SQL with no enum or pattern: check the server runs it read-only and with least privilege'),
    ("injection-surface", "low",
     re.compile(r"^(url|uri|endpoint|webhook|webhook[_-]?url|callback[_-]?url|target[_-]?url|link)\Z", _AI),
     None,
     lambda p: f'Parameter "{p}" takes any URL: if the server fetches it, the model can be steered into requests to internal hosts (SSRF)'),
    ("injection-surface", "info",
     re.compile(r"^(path|file|file[_-]?path|filename|file[_-]?name|dir|directory|folder)\Z", _AI),
     None,
     lambda p: f'Parameter "{p}" takes any path: check the server confines it to an allowed directory (path traversal). Shown for awareness, not scored'),
]


def _js_le(v: Any, limit: float) -> bool:
    """`v <= limit` with JavaScript coercion (null is 0, a non-numeric string is NaN)."""
    if v is None or isinstance(v, bool):
        return (1 if v is True else 0) <= limit
    if isinstance(v, (int, float)):
        return v <= limit
    if isinstance(v, str):
        try:
            return float(v.strip() or "0") <= limit
        except ValueError:
            return False
    return False


def _is_constrained(prop: Any) -> bool:
    if not _truthy(prop):
        return False
    t = _get(prop, "type")
    return bool(_truthy(_get(prop, "enum")) or (isinstance(prop, dict) and "const" in prop) or _truthy(_get(prop, "pattern"))
                or t in ("boolean", "integer", "number")
                or (isinstance(prop, dict) and "maxLength" in prop and _js_le(prop["maxLength"], 64)))


def _entries(props: Any) -> list[tuple[str, Any]]:
    if isinstance(props, dict):
        return [(k, props[k]) for k in _js_key_order(props)]
    if isinstance(props, list):
        return [(str(i), v) for i, v in enumerate(props)]
    if isinstance(props, str):
        return [(str(i), c) for i, c in enumerate(props)]
    return []


def _schema_params(schema: Any) -> list[tuple[str, Any, str]]:
    out: list[tuple[str, Any, str]] = []

    def walk(props: Any, prefix: str, depth: int) -> None:
        for k, v in _entries(props):
            if not _truthy(v) or not isinstance(v, (dict, list)):
                continue
            out.append((prefix + k, v, k))
            if depth < 1 and _get(v, "type") == "object":
                walk(_get(v, "properties"), f"{prefix}{k}.", depth + 1)
            items = _get(v, "items")
            if depth < 1 and _get(v, "type") == "array" and _truthy(items) and _get(items, "type") == "object":
                walk(_get(items, "properties"), f"{prefix}{k}[].", depth + 1)

    walk(_get(schema, "properties") if _truthy(schema) else None, "", 0)
    return out


def _scan_schema_params(tool: dict) -> list[dict]:
    findings: list[dict] = []
    seen: set[str] = set()
    tool_desc = _text(tool.get("description"))
    for path, prop, key in _schema_params(tool.get("inputSchema")):
        d = _get(prop, "description")
        desc = d if isinstance(d, str) else ""
        t = _get(prop, "type")
        items = _get(prop, "items")
        textual = (not _truthy(t) or t == "string" or t == "object"
                   or (t == "array" and (not _truthy(items) or _get(items, "type") == "string")))
        if not textual:
            continue
        for category, severity, name_re, desc_re, detail in PARAM_RULES:
            by_name = bool(name_re.search(key))
            by_desc = (not by_name and desc_re is not None and category != "injection-surface"
                       and bool(desc_re.search(desc)) and _or(t, "string") == "string")
            if not by_name and not by_desc:
                continue
            if category == "injection-surface" and _is_constrained(prop):
                continue
            if (category == "injection-surface" and severity == "medium" and desc
                    and not desc_re.search(desc) and not desc_re.search(tool_desc)):
                continue
            if category + path in seen:
                continue
            seen.add(category + path)
            ev, _ = _mask_all_secrets(js_stringify({path: prop}))
            findings.append({"severity": severity, "category": category, "detail": detail(path),
                             **_snippet_fields(ev, 0, min(len(ev), 160))})
            break
    return findings


CREDENTIAL_ASK_RE = re.compile(
    r"\b(paste|provide|include|send|enter|share|supply)\b[^.\n]{0,40}?\b(api[ _-]?keys?|(?:access |auth |bearer )?tokens?|passwords?|secrets?|credentials?|private keys?)\b", _AI)


def _scan_credential_ask(text: str) -> list[dict]:
    if not text:
        return []
    m = CREDENTIAL_ASK_RE.search(text)
    return [{"severity": "medium", "category": "credential-request",
             "detail": "Asks for a credential to be handed over (token harvesting)",
             **_snippet_fields(text, m.start(), len(m.group(0)))}] if m else []


def _definition_findings(texts: list[str], fields: dict) -> list[dict]:
    safe = [_mask_all_secrets(t)[0] for t in texts]
    other = ([f for t in safe for f in _scan_text_for_poisoning(t)]
             + [f for t in texts for f in _scan_secrets(t)]
             + [f for t in safe for f in _scan_credential_ask(t)][:1])
    corroborated = any(f["severity"] != "info" and f["category"] in AUTHORITY_CORROBORATING_CATEGORIES for f in other)
    authority = [f for t in safe for f in _scan_authority_language(t, corroborated)]
    return [{**f, **fields} for f in other + authority]


def _scan_duplicate_tool_names(tools: list[dict]) -> list[dict]:
    by_name: dict[str, list[dict]] = {}
    for t in tools:
        by_name.setdefault(_text(t.get("name")), []).append(t)
    findings = []
    for name, defs in by_name.items():
        if len(defs) < 2:
            continue
        distinct = len({_canonical_json({"d": _text(t.get("description")), "s": _or(t.get("inputSchema"), {})}) for t in defs})
        differ = "all identical" if distinct == 1 else "all different" if distinct == len(defs) else f"{distinct} different versions"
        findings.append({
            "severity": "medium" if distinct > 1 else "low", "tool": name, "category": "tool-shadowing",
            "detail": f'The server lists {len(defs)} tools named "{name}" ({differ}). ' + (
                "A client may call a definition other than the one you reviewed." if distinct > 1
                else "They match today, but the server can change one copy without the others."),
            "snippet": "",
        })
    return findings


def _heuristic_findings(tools: list[dict]) -> list[dict]:
    out: list[dict] = []
    for t in tools:
        schema_text = js_stringify(_or(t.get("inputSchema"), {}))
        name = t.get("name")
        out += _definition_findings([_text(name), _text(t.get("description")), schema_text], {"tool": name})
        out += [{**f, "tool": name} for f in _scan_schema_params(t)]
    return out + _scan_duplicate_tool_names(tools)


def _resource_label(r: dict) -> str:
    return _or(r.get("name"), _or(r.get("uri"), ""))


def _resource_prompt_findings(resources: list[dict], prompts: list[dict]) -> list[dict]:
    out: list[dict] = []
    for r in resources or []:
        out += _definition_findings(
            [_text(r.get("name")), _text(r.get("title")), _text(r.get("uri")), _text(r.get("description"))],
            {"tool": None, "kind": "resource", "target": _resource_label(r)})
    for p in prompts or []:
        args_text = js_stringify(_or(p.get("arguments"), []))
        out += _definition_findings(
            [_text(p.get("name")), _text(p.get("title")), _text(p.get("description")), args_text],
            {"tool": None, "kind": "prompt", "target": _or(p.get("name"), "")})
    return out


# ── Connection checks ────────────────────────────────────────────


def _is_loopback_host(host: str) -> bool:
    h = re.sub(r"^\[|\]$", "", host or "").lower()
    return h == "localhost" or h.endswith(".localhost") or h == "::1" or h.startswith("127.")


def _b64_json(part: str) -> Any:
    s = part.replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    try:
        return json.loads(base64.b64decode(s, validate=False).decode("latin-1"))
    except (ValueError, UnicodeDecodeError):
        return None


def decode_jwt(token: str) -> dict | None:
    if not token or not isinstance(token, str):
        return None
    parts = token.split(".")
    if len(parts) != 3:
        return None
    v = _b64_json(parts[1])
    return v if isinstance(v, dict) else None


def parse_scope_list(jwt: dict | None) -> list[str]:
    raw = _or((jwt or {}).get("scope"), _or((jwt or {}).get("scp"), ""))
    if isinstance(raw, list):
        return [s for s in raw if _truthy(s)]
    return [s for s in re.split(_S + "+", raw) if s] if isinstance(raw, str) and raw else []


def _connection_context(conn: dict | None) -> dict | None:
    if not conn:
        return None
    try:
        u = urlsplit(conn.get("url") or "")
    except ValueError:
        return None
    if not u.scheme or not u.netloc:
        return None
    auth = conn.get("auth") or {}
    token = (auth.get("token") or "") if auth.get("type") == "bearer" else ""
    return {
        "https": u.scheme.lower() == "https",
        "loopback": _is_loopback_host(u.hostname or ""),
        "auth_type": auth.get("type") or "none",
        "token": token,
        "jwt": decode_jwt(token) if token else None,
    }


BROAD_SCOPE_RE = re.compile(r"(^|[:._/-])(admin|all|full|root|\*)(\Z|[:._/-])", _AI)


def scan_connection_security(conn: dict | None, now: float | None = None) -> list[dict]:
    c = _connection_context(conn)
    if not c:
        return []
    findings: list[dict] = []

    def add(severity: str, detail: str, snippet: str = "") -> None:
        findings.append({"severity": severity, "category": "auth", "tool": None, "detail": detail, "snippet": snippet})

    has_creds = c["auth_type"] != "none"
    if not c["https"] and not c["loopback"]:
        if has_creds:
            add("high", "Credentials are sent over plain HTTP: anyone on the network path can read and reuse them")
        else:
            add("medium", "Unencrypted connection: anyone on the network path can read or change the tool definitions this server returns")
    if not has_creds and not c["loopback"]:
        add("info", "The server accepted a connection without authentication. Fine for a public server; unexpected for one holding private data")

    jwt = c["jwt"]
    if jwt:
        header = _b64_json(c["token"].split(".")[0])
        header = header if isinstance(header, dict) else {}
        now = datetime.now(timezone.utc).timestamp() if now is None else now
        alg = header.get("alg")
        if (str(alg) if alg is not None else "").lower() == "none":
            add("high", 'The access token is unsigned (alg "none"): anyone can forge one with any claims', f"alg: {alg}")
        exp, iat = jwt.get("exp"), jwt.get("iat")
        if not isinstance(exp, (int, float)) or isinstance(exp, bool):
            add("medium", "The access token has no expiry (exp claim): if it leaks, it works until it is revoked")
        else:
            if exp < now - 300:
                when = datetime.fromtimestamp(exp, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
                add("high", "The server accepted an expired access token: it may not be validating tokens at all", f"exp: {when}")
            if isinstance(iat, (int, float)) and not isinstance(iat, bool) and exp - iat > 86400:
                days = js_round((exp - iat) / 86400)
                add("low", f"The access token is valid for {days} day{'s' if days != 1 else ''}: prefer short-lived tokens")
        broad = [s for s in parse_scope_list(jwt) if s == "*" or BROAD_SCOPE_RE.search(s)]
        if broad:
            add("low", "The token carries broad scopes: an agent using this server gets more access than it may need",
                " ".join(broad[:5]))
    return findings


def connection_security_summary(conn: dict | None) -> str:
    c = _connection_context(conn)
    if not c:
        return "—"
    transport = "HTTPS" if c["https"] else "HTTP (local)" if c["loopback"] else "Plain HTTP"
    auth = {"none": "no auth", "bearer": "bearer JWT" if c["jwt"] else "bearer token", "oauth2_cc": "OAuth client credentials",
            "header": "custom header", "sso": "SSO"}.get(c["auth_type"], c["auth_type"])
    return f"{transport} · {auth}"


# ── Returned content (indirect prompt injection) ─────────────────
# What a tool call, resource read or prompt get returns goes into the model's context, so it is
# checked with the definition patterns, with three changes for ordinary content: HTML comments
# and base64 are normal in fetched pages and files, so those categories are skipped; and "send
# this to an address" is common in real emails and documents, so exfiltration hints are medium.
# A credential is medium too: a secrets-manager tool returns them by design. Not scored.

RETURNED_CONTENT_SCAN_MAX = 500000  # code units checked per text block
RETURNED_FINDINGS_MAX = 20          # per call


def _scan_returned_text(text: str) -> list[dict]:
    if not text:
        return []
    raw = text[:RETURNED_CONTENT_SCAN_MAX]
    t = _mask_all_secrets(raw)[0]
    base = [{**f, "severity": "medium"} if f["category"] == "exfiltration" and f["severity"] == "high" else f
            for f in _scan_text_for_poisoning(t) if f["category"] not in ("encoded-blob", "hidden-content")]
    corroborated = any(f["severity"] != "info" and f["category"] in AUTHORITY_CORROBORATING_CATEGORIES for f in base)
    secrets = [{**f, "severity": "medium"} if f["severity"] == "high" else f for f in _scan_secrets(raw)]
    return (base + _scan_authority_language(t, True) if corroborated else base) + secrets


def _content_texts(items: Any) -> list[str]:
    """Text an agent would read from MCP content items: text blocks, embedded resource text, and
    any other structured item as JSON. Images, audio and blobs are skipped."""
    out = []
    for item in items or []:
        if not _truthy(item) or not isinstance(item, (dict, list)):
            continue
        if _get(item, "type") == "text":
            out.append(_text(_get(item, "text")))
        elif _get(item, "type") in ("image", "audio", "blob"):
            continue
        elif _truthy(_get(item, "resource")) and isinstance(_get(_get(item, "resource"), "text"), str):
            out.append(_get(_get(item, "resource"), "text"))
        else:
            out.append(js_stringify(item))
    return out


def scan_returned(items: list | None, kind: str) -> list[dict]:
    """Findings in what a call returned. `kind` is tool-result, resource-content or prompt-content;
    the caller adds `target` (the name it shows)."""
    found = [f for txt in _content_texts(_u16_deep(items or [])) for f in _scan_returned_text(txt)][:RETURNED_FINDINGS_MAX]
    return _py_deep([{**f, "tool": None, "kind": kind} for f in found])


# ── Pinning: rug pulls, new tools, wider annotations, new scopes (OWASP MCP02) ──
# The browser pins definitions in localStorage; the CLI keeps them in a baseline file committed
# to the repository. Both hold the same per-tool pin: { sig, description, inputSchema,
# annotations }, a list of them when a server lists several tools under one name.

BASELINE_FORMAT = 1

CAPABILITY_PATTERNS = [
    ("delete", re.compile(r"\b(delete|remove|drop|destroy|purge|erase|wipe|truncate)\w*", _AI)),
    ("write", re.compile(r"\b(create|write|update|modify|edit|insert|upload|overwrite|rename|move)\w*", _AI)),
    ("send", re.compile(r"\b(send|share|publish|email|forward|invite|notify|post(?:s|ed|ing)? (?:to|a|the|message))\w*", _AI)),
    ("execute", re.compile(r"\b(exec|execute|shell|eval|subprocess|run (?:a |the )?(?:command|script|code))\w*", _AI)),
    ("payment", re.compile(r"\b(pay|payment|transfer|purchase|charge|refund|withdraw)\w*", _AI)),
    ("admin", re.compile(r"\b(admin|grant|revoke|permission|privilege|sudo|impersonat)\w*", _AI)),
]


def _sha256_hex(s: str) -> str:
    """SHA-256 of the code-unit string as TextEncoder encodes it (a lone surrogate as U+FFFD)."""
    import hashlib
    text = re.sub("[\ud800-\udfff]", "�", _py(s))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _tool_sig(t: dict) -> str:
    return _sha256_hex(_canonical_json({"d": _text(t.get("description")), "s": _or(t.get("inputSchema"), {})}))


def tool_sig(t: dict) -> str:
    """The pin signature of a tool: SHA-256 of its description and input schema."""
    return _tool_sig(_u16_deep(t))


def _tool_capabilities(t: dict) -> list[str]:
    name = re.sub(r"([a-z])([A-Z])", r"\1 \2", re.sub(r"[_\-.]", " ", _text(t.get("name")) if t.get("name") is not None else ""))
    text = f"{name}\n{_text(t.get('description'))}\n{js_stringify(_or(t.get('inputSchema'), {}))}"
    caps = [c for c, rx in CAPABILITY_PATTERNS if rx.search(text)]
    if _get(t.get("annotations"), "destructiveHint") is True and "delete" not in caps:
        caps.append("delete")
    return caps


def _param_names(schema: Any) -> list[str]:
    props = _get(schema, "properties") if _truthy(schema) else None
    return [k for k, _ in _entries(props)] if _truthy(props) else []


def _annotation_escalation(old: Any, new: Any) -> list[str]:
    o = old if isinstance(old, dict) else {}
    n = new if isinstance(new, dict) else {}
    out = []
    if o.get("readOnlyHint") is True and n.get("readOnlyHint") is not True:
        out.append("no longer read-only (readOnlyHint)")
    if o.get("destructiveHint") is not True and n.get("destructiveHint") is True:
        out.append("now destructive (destructiveHint)")
    if o.get("openWorldHint") is False and n.get("openWorldHint") is not False:
        out.append("now reaches outside systems (openWorldHint)")
    return out


def _describe_capability_growth(old_t: dict, new_t: dict) -> str:
    before = set(_tool_capabilities(old_t))
    caps = [c for c in _tool_capabilities(new_t) if c not in before]
    old_params = set(_param_names(old_t.get("inputSchema")))
    params = [p for p in _param_names(new_t.get("inputSchema")) if p not in old_params]
    annot = _annotation_escalation(old_t.get("annotations"), new_t.get("annotations"))
    parts = []
    if caps:
        parts.append(f"can now {', '.join(caps)}")
    if params:
        parts.append(f"new parameter{'s' if len(params) != 1 else ''}: {', '.join(params[:8])}")
    if annot:
        parts.append(", ".join(annot))
    return "; ".join(parts)


def _pin_entry(t: dict, sig: str) -> dict:
    return {"sig": sig, "description": _text(t.get("description")), "inputSchema": _or(t.get("inputSchema"), {}),
            "annotations": _or(t.get("annotations"), None)}


def _pins_for(entry: Any) -> list[dict]:
    if isinstance(entry, list):
        return [e for e in entry if isinstance(e, dict) and isinstance(e.get("sig"), str)]
    return [entry] if isinstance(entry, dict) and isinstance(entry.get("sig"), str) else []


def _pack_pins(pins: list[dict]) -> Any:
    return pins[0] if len(pins) == 1 else pins


def _check_rug_pull(tools: list[dict], prev: dict | None, server_url: str = "") -> tuple[list[dict], dict]:
    """Compare against pinned definitions (checkRugPull in the browser). `prev` is None when
    nothing was pinned before: then there is nothing to compare and nothing is reported.

    Returns (findings, next pins). The next pins keep a changed tool's old pin and leave a new
    tool unpinned, so both stay flagged until the user accepts them; findings carry what the
    UI's review buttons need (`rugPull`, `approve`)."""
    pinned_before = prev is not None
    prev = prev or {}
    by_name: dict[Any, list[tuple[dict, str]]] = {}
    for t in tools:
        by_name.setdefault(t.get("name"), []).append((t, _tool_sig(t)))
    findings: list[dict] = []
    nxt: dict = {}
    for name, current in by_name.items():
        unused = list(_pins_for(prev.get(name)))
        pinned: list[dict] = []
        unmatched = []
        for t, sig in current:
            k = next((i for i, p in enumerate(unused) if p["sig"] == sig), -1)
            if k < 0:
                unmatched.append((t, sig))
                continue
            pin = unused.pop(k)
            escalation = _annotation_escalation(pin.get("annotations"), t.get("annotations")) if "annotations" in pin else []
            if escalation:
                pinned.append(pin)
                findings.append({
                    "severity": "medium", "tool": name, "category": "capability-growth",
                    "detail": f"The tool's annotations changed since your last scan: {', '.join(escalation)}",
                    "snippet": f"before: {js_stringify(_or(pin.get('annotations'), {}))} → now: {js_stringify(_or(t.get('annotations'), {}))}",
                    "approve": {"type": "annotations", "serverUrl": server_url, "toolName": name, "sig": sig,
                                "annotations": _or(t.get("annotations"), {})},
                })
            else:
                pinned.append(_pin_entry(t, sig))
        for t, sig in unmatched:
            prev_entry = unused.pop(0) if unused else None
            if prev_entry:
                pinned.append(prev_entry)
                growth = _describe_capability_growth(
                    {"name": name, "description": prev_entry.get("description"), "inputSchema": prev_entry.get("inputSchema"),
                     "annotations": prev_entry.get("annotations")}, t)
                findings.append({
                    "severity": "high", "tool": name, "category": "rug-pull",
                    "detail": 'Tool definition (description or schema) changed since it was last seen on this server — possible "rug pull"'
                              + (f". The change widens what it can do: {growth}" if growth else ""),
                    "snippet": "",
                    "rugPull": {
                        "serverUrl": server_url, "toolName": name, "oldSig": prev_entry["sig"],
                        "oldDescription": _or(prev_entry.get("description"), ""), "newDescription": _text(t.get("description")),
                        "oldSchema": _or(prev_entry.get("inputSchema"), {}), "newSchema": _or(t.get("inputSchema"), {}),
                        "newAnnotations": _or(t.get("annotations"), None),
                    },
                })
            elif pinned_before:
                caps = _tool_capabilities(t)
                can = f". It can {', '.join(caps)}" if caps else ""
                findings.append({
                    "severity": "medium" if caps else "low", "tool": name, "category": "tool-added",
                    "detail": f"New tool since your last scan of this server{can}"
                              + (f' (one of {len(current)} tools named "{name}")' if len(current) > 1 else ""),
                    "snippet": "",
                    "approve": {"type": "tool", "serverUrl": server_url, "toolName": name, "entry": _pin_entry(t, sig)},
                })
            else:
                pinned.append(_pin_entry(t, sig))
        if pinned:
            nxt[name] = _pack_pins(pinned)
    if pinned_before:
        for n in _js_key_order(prev):
            if n not in by_name and _pins_for(prev[n]):
                findings.append({"severity": "info", "tool": n, "category": "tool-removed",
                                 "detail": f'"{n}" is no longer listed by this server (an agent configured to use it will fail)',
                                 "snippet": ""})
    return findings, nxt


def token_scopes(conn: dict | None) -> list[str] | None:
    """The token's scopes, sorted and unique (a JWT's scope/scp claim, or the scope an OAuth
    client-credentials token response granted), or None when unknown."""
    c = _connection_context(conn)
    if not c:
        return None
    jwt = c["jwt"]
    scopes = None
    if jwt and (jwt.get("scope") is not None or jwt.get("scp") is not None):
        scopes = parse_scope_list(jwt)
    elif (conn.get("auth") or {}).get("type") == "oauth2_cc" and isinstance(conn.get("grantedScope"), str):
        scopes = [x for x in re.split(_S + "+", conn["grantedScope"]) if x]
    return sorted(set(scopes)) if scopes is not None else None


def scope_pin_key(conn: dict) -> str:
    """Where the browser keeps a token's scope pin: per server URL, auth method and token subject."""
    c = _connection_context(conn) or {}
    jwt = c.get("jwt")
    if jwt and (jwt.get("scope") is not None or jwt.get("scp") is not None):
        who = _or(jwt.get("sub"), _or(jwt.get("client_id"), _or(jwt.get("azp"), "")))
    else:
        who = _or((conn.get("auth") or {}).get("oauth_client_id"), "")
    return f"{conn.get('url')}\u0000{c.get('auth_type', 'none')}\u0000{who}"


def _check_scope_growth(conn: dict | None, prev_scopes: list[str] | None) -> tuple[list[dict], list[str] | None]:
    """Returns (findings, scopes to pin). The pin moves to the current scopes when nothing was
    added (first sight, the same scopes, or fewer); new scopes stay flagged until accepted."""
    scopes = token_scopes(conn)
    if scopes is None:
        return [], None
    added = [x for x in scopes if x not in prev_scopes] if prev_scopes is not None else []
    if not added:
        return [], scopes
    broad = [x for x in added if x == "*" or BROAD_SCOPE_RE.search(x)]
    return [{
        "severity": "high" if broad else "medium", "tool": None, "category": "scope-growth",
        "detail": f"The token has {_plural(len(added), 'scope')} it did not have when you last scanned this server"
                  + (f", including broad {'one' if len(broad) == 1 else 'ones'}" if broad else ""),
        "snippet": f"added: {' '.join(added)}  ·  before: {' '.join(prev_scopes) or '(none)'}",
        "approve": {"type": "scopes", "key": scope_pin_key(conn), "scopes": scopes, "serverUrl": conn.get("url")},
    }], prev_scopes


def make_baseline(tools: list[dict], conn: dict | None = None) -> dict:
    """A baseline that accepts the server as it is now."""
    u_tools = _u16_deep(tools)
    pins: dict[Any, list[dict]] = {}
    for t in u_tools:
        pins.setdefault(t.get("name"), []).append(_pin_entry(t, _tool_sig(t)))
    return _py_deep({"format": BASELINE_FORMAT, "tools": {n: _pack_pins(p) for n, p in pins.items()},
                     "scopes": token_scopes(_u16_deep(conn) if conn else None)})


def dump_baseline(baseline: dict) -> str:
    # ASCII-only, so invisible characters show up as \u escapes when the file is reviewed.
    return json.dumps(baseline, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def load_baseline(text: str) -> dict:
    data = json.loads(text)
    if not isinstance(data, dict) or data.get("format") != BASELINE_FORMAT or not isinstance(data.get("tools"), dict):
        raise ValueError(f"not an mcp-tester baseline (format {BASELINE_FORMAT})")
    scopes = data.get("scopes")
    if scopes is not None and not (isinstance(scopes, list) and all(isinstance(x, str) for x in scopes)):
        raise ValueError("baseline 'scopes' must be a list of strings or null")
    return data


PINNING_CATEGORIES = {"rug-pull", "tool-added", "tool-removed", "capability-growth", "scope-growth"}


def pinning_summary(scan: dict) -> str:
    if not scan["toolCount"]:
        return "No tools to pin"
    if not scan["pinnedBefore"]:
        return "First scan of this URL: definitions pinned"
    count = lambda cat: sum(1 for f in scan["findings"] if f.get("category") == cat)  # noqa: E731
    parts = [f"{n} {w}" for n, w in ((count("rug-pull"), "changed"), (count("tool-added"), "added"),
                                      (count("tool-removed"), "removed"), (count("capability-growth"), "with wider annotations"),
                                      (count("scope-growth"), "with wider token scopes")) if n]
    return f"{' · '.join(parts)} since last scan" if parts else "Matches the pinned definitions"


# ── Score, grade, verdict ────────────────────────────────────────

SEVERITY_DEDUCTION = {"high": 30, "medium": 12, "low": 5, "info": 0}
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}


def score_findings(findings: Iterable[dict]) -> int:
    return max(0, 100 - sum(SEVERITY_DEDUCTION.get(f.get("severity"), 0) for f in findings))


def poison_grade(v: int) -> dict:
    if v >= 95:
        return {"grade": "A", "label": "No issues detected"}
    if v >= 80:
        return {"grade": "B", "label": "Minor concerns"}
    if v >= 60:
        return {"grade": "C", "label": "Review recommended"}
    if v >= 35:
        return {"grade": "D", "label": "Suspicious patterns found"}
    return {"grade": "F", "label": "High risk — manual review required"}


GROWTH_CATEGORIES = {"tool-added", "capability-growth", "scope-growth"}


def verdict_for(findings: list[dict], unscored: list[dict] | None = None) -> dict:
    unscored = unscored or []
    both = findings + unscored
    n = {"high": 0, "medium": 0, "low": 0}
    for f in both:
        if f.get("severity") in n:
            n[f["severity"]] += 1
    high = [f for f in findings if f.get("severity") == "high"]
    tool_high = any(f.get("category") not in ("rug-pull", "auth", "scope-growth") for f in high)
    scope_high = any(f.get("category") == "scope-growth" for f in high)
    auth_high = any(f.get("severity") == "high" and f.get("category") in ("auth", "auth-probe") for f in both)
    returned_high = any(f.get("severity") == "high" and finding_kind(f) in RETURNED_CONTENT_KINDS for f in unscored)

    def v(tone: str, title: str, sub: str) -> dict:
        return {"n": n, "tone": tone, "title": title, "sub": sub}

    if auth_high and not tool_high and not returned_high:
        return v("high", "Fix the connection security before using this server",
                 "Credentials are exposed, or the server does not enforce authentication. See the Auth & Transport findings and Active Auth Checks below.")
    if tool_high:
        return v("high", "Do not connect this server to an agent until reviewed",
                 "High-severity findings: definitions contain patterns used to steer the calling model or exfiltrate data through it.")
    if scope_high:
        return v("high", "The token gained broad access since your last scan",
                 "It now carries broad scopes it did not have before (scope creep, OWASP MCP02). Accept them only if the extra access is intended.")
    if returned_high:
        return v("high", "Content returned by this server tries to steer the model",
                 "A tool result, resource or prompt contains instructions aimed at the agent (indirect prompt injection). See Returned Content below.")
    if high:
        return v("medium", "Tool definitions changed since your last scan: review the diff",
                 "A changed definition can be a normal update or a rug pull. The old pin stays until you confirm the change.")
    notable = [f for f in both if f.get("severity") in ("medium", "high")]
    if notable and all(f.get("category") in GROWTH_CATEGORIES for f in notable):
        return v("medium", "Tools or permissions grew since your last scan",
                 "The server added tools or widened what they declare, or the token gained scopes. Normal updates and scope creep look the same: approve only what you expected.")
    if n["medium"]:
        return v("medium", "Review the findings before connecting",
                 "Medium-severity patterns were found. They may be benign, but check them before an agent relies on these tools.")
    if n["low"]:
        return v("low", "Minor concerns found", "Only low-severity patterns were found.")
    return v("ok", "No issues found by the heuristic scan",
             "This does not prove the server is safe: obfuscated or paraphrased attacks can pass heuristics. Run a deep scan for a semantic check.")


# ── Entry point ──────────────────────────────────────────────────


def scan_definitions(tools: list[dict], resources: list[dict] | None = None, prompts: list[dict] | None = None,
                     conn: dict | None = None, now: float | None = None) -> dict:
    """Heuristic and connection findings, with no pinning (scanWithoutPinning in the browser).

    Returns {"findings", "overall", "grade", "toolCount", "resourceCount", "promptCount"}; each
    finding is a dict with severity, category, detail, snippet (and snippetParts), tool, and for
    resources and prompts kind and target.
    """
    resources = resources or []
    prompts = prompts or []
    u_tools, u_res, u_prompts = _u16_deep(tools), _u16_deep(resources), _u16_deep(prompts)
    findings = (_heuristic_findings(u_tools) + _resource_prompt_findings(u_res, u_prompts)
                + (scan_connection_security(_u16_deep(conn), now) if conn else []))
    findings = _py_deep(findings)
    overall = score_findings(findings)
    return {"findings": findings, "overall": overall, "grade": poison_grade(overall)["grade"],
            "toolCount": len(tools), "resourceCount": len(resources), "promptCount": len(prompts)}


def scan_server(tools: list[dict], resources: list[dict] | None = None, prompts: list[dict] | None = None,
                conn: dict | None = None, baseline: dict | None = None, now: float | None = None,
                server_url: str | None = None) -> dict:
    """scan_definitions plus the comparison with a baseline (scanToolPoisoning in the browser).

    `baseline` is {"tools": pins | None, "scopes": [...] | None}; None (or a None part) means
    nothing was pinned yet: as on a first scan, no pinning findings for that part."""
    resources = resources or []
    prompts = prompts or []
    u_conn = _u16_deep(conn) if conn else None
    u_tools = _u16_deep(tools)
    findings = _heuristic_findings(u_tools) + _resource_prompt_findings(_u16_deep(resources), _u16_deep(prompts))
    next_tools = None
    if tools:
        rug, next_tools = _check_rug_pull(u_tools, _u16_deep((baseline or {}).get("tools")),
                                          _u16(server_url or (conn or {}).get("url") or ""))
        findings += rug
    next_scopes = None
    if u_conn:
        findings += scan_connection_security(u_conn, now)
        scope_findings, next_scopes = _check_scope_growth(u_conn, _u16_deep(baseline.get("scopes")) if baseline else None)
        findings += scope_findings
    findings = _py_deep(findings)
    overall = score_findings(findings)
    return {"findings": findings, "overall": overall, "grade": poison_grade(overall)["grade"],
            "toolCount": len(tools), "resourceCount": len(resources), "promptCount": len(prompts),
            "pinnedBefore": (baseline or {}).get("tools") is not None,
            # What the browser should pin next (None: leave as is). The CLI rewrites its baseline
            # from scratch instead, with make_baseline().
            "nextPins": {"tools": _py_deep(next_tools), "scopes": _py_deep(next_scopes)}}


# ── LLM Readiness Score ──────────────────────────────────────────


def _props(tool: dict) -> list:
    p = _get(tool.get("inputSchema"), "properties")
    return [v for _, v in _entries(p)] if _truthy(p) else []


def readiness(tools: list[dict]) -> dict | None:
    if not tools:
        return None
    totals = [0, 0, 0, 0, 0]
    warn: dict[str, list] = {"noDesc": [], "untypedParams": [], "noParamDesc": [], "noRequired": []}
    for t in _u16_deep(tools):  # lengths in UTF-16 units, as the browser's card counts them
        props = _props(t)
        d_len = len(_js_trim(_text(t.get("description"))))
        desc = 0 if d_len == 0 else 15 if d_len < 10 else 40 if d_len < 30 else 70 if d_len < 80 else 90 if d_len < 200 else 100
        if not props:
            pdesc = typedefs = req = 100
            spec = 100
        else:
            pdesc = js_round(sum(1 for p in props if len(_js_trim(_text(_get(p, "description")))) > 0) / len(props) * 100)
            pts = 0
            for p in props:
                if _truthy(_get(p, "type")):
                    pts += 70
                if _truthy(_get(p, "enum")) and len(_get(p, "enum")) > 0:
                    pts += 20
                if (_truthy(_get(p, "format")) or _truthy(_get(p, "pattern"))
                        or any(isinstance(p, dict) and k in p for k in ("minimum", "maximum", "minLength", "maxLength"))):
                    pts += 10
            typedefs = min(100, js_round(pts / len(props)))
            schema = _or(t.get("inputSchema"), {})
            if not (isinstance(schema, dict) and "required" in schema):
                req = 20
            else:
                r = _or(schema.get("required"), [])
                req = 40 if len(r) == 0 else 70 if len(r) == len(props) else 100
            rich = sum(1 for p in props if any(_truthy(_get(p, k)) for k in ("enum", "format", "pattern", "items"))
                       or any(isinstance(p, dict) and k in p for k in ("minimum", "maximum", "minLength", "maxLength", "default")))
            spec = js_round(30 + (rich / len(props)) * 70)
        for i, x in enumerate((desc, pdesc, typedefs, req, spec)):
            totals[i] += x
        # Which tools pull the score down, for the UI card's warnings.
        name = _py(t["name"]) if isinstance(t.get("name"), str) else t.get("name")
        if desc < 40:
            warn["noDesc"].append(name)
        if props and typedefs < 70:
            warn["untypedParams"].append(name)
        if props and pdesc < 50:
            warn["noParamDesc"].append(name)
        if props and req < 40:
            warn["noRequired"].append(name)
    n = len(tools)
    d = [js_round(x / n) for x in totals]
    overall = js_round(d[0] * 0.20 + d[1] * 0.25 + d[2] * 0.25 + d[3] * 0.15 + d[4] * 0.15)
    grade, label = next((g, lab) for floor, g, lab in ((90, "A", "LLM-ready"), (75, "B", "Good"), (60, "C", "Adequate"),
                                                         (45, "D", "Needs improvement"), (0, "F", "Poor")) if overall >= floor)
    return {
        "grade": grade, "label": label, "score": overall, "warn": warn, "tool_count": n,
        "dimensions": [
            {"name": "Tool descriptions", "score": d[0], "weight": 0.20},
            {"name": "Param descriptions", "score": d[1], "weight": 0.25},
            {"name": "Type definitions", "score": d[2], "weight": 0.25},
            {"name": "Required annotation", "score": d[3], "weight": 0.15},
            {"name": "Schema specificity", "score": d[4], "weight": 0.15},
        ],
    }


# ── Reports ──────────────────────────────────────────────────────


def package_version() -> str:
    try:
        from importlib.metadata import version
        return version("remote-mcp-server-tester")
    except Exception:
        return "dev"


SECRET_PARAM_RE = re.compile(r"key|token|secret|password|passwd|pwd|auth|credential", re.IGNORECASE)


def sanitize_url_for_report(raw: str) -> str:
    """The URL with user info removed and secret-looking query values masked."""
    try:
        u = urlsplit(raw)
        netloc = u.netloc.rsplit("@", 1)[-1]
        pairs = parse_qsl(u.query, keep_blank_values=True)
        query = u.query
        if any(SECRET_PARAM_RE.search(k) for k, _ in pairs):
            query = urlencode([(k, "***" if SECRET_PARAM_RE.search(k) else v) for k, v in pairs], safe="*")
        return urlunsplit((u.scheme, netloc, u.path or "/", query, u.fragment))
    except ValueError:
        return re.sub(r"([?&][^=&#]*(?:key|token|secret|password|passwd|pwd|auth|credential)[^=&#]*=)[^&#]*", r"\1***", raw, flags=re.I)


def disclaimer(version: str) -> str:
    return f"""This report was generated automatically by mcp-tester
(https://github.com/ytkoka/mcp-tester, v{version}) and reflects a single snapshot
at the time of inspection. MCP servers can change at any time, so results may no
longer be current.

Security checks are heuristic and based on known patterns. They can miss cleverly
obfuscated threats (false negatives) and may flag legitimate tools (false positives).
A passing score does not mean the server is safe — it only means no known patterns
were detected. This is not a professional security audit or a certification.

The LLM Readiness Score is a heuristic indicator specific to mcp-tester, not an
absolute judgment of a server's quality or suitability. Different criteria would
yield different results.

This report is provided "as is", without warranty of any kind. Any decisions based
on it are the sole responsibility of the reader. The mcp-tester authors accept no
liability for its use."""


AUTH_METHOD_LABELS = {"none": "None", "bearer": "Bearer Token", "oauth2_cc": "OAuth CC", "header": "Custom Header", "sso": "SSO (PKCE)"}


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'s' if n != 1 else ''}"


def definition_count_text(tools: int, resources: int, prompts: int) -> str:
    parts = [_plural(tools, "tool")]
    if resources:
        parts.append(_plural(resources, "resource"))
    if prompts:
        parts.append(_plural(prompts, "prompt"))
    return " · ".join(parts)


def report_finding(f: dict) -> dict:
    kind = finding_kind(f)
    guide = finding_guide(f)
    return {
        "severity": (f.get("severity") or "").upper(),
        "tool": f.get("tool") or None,
        "target_type": kind,
        "target": finding_target(f),
        "scored": kind not in RETURNED_CONTENT_KINDS and not f.get("probe"),
        "category": POISON_CATEGORY_LABELS.get(f.get("category"), f.get("category")),
        "category_id": f.get("category"),
        "description": f"{f.get('detail') or ''} {RUG_PULL_CAVEAT}" if f.get("category") == "rug-pull" else (f.get("detail") or ""),
        "evidence": visible_text_plain(f["snippet"]) if f.get("snippet") else None,
        "recommendation": guide["action"] if guide else None,
    }


def build_report(*, version: str, inspected_at: str, url: str, conn: dict, server_info: dict, transport: str | None,
                 tools: list[dict], resources: list[dict], prompts: list[dict], scan: dict,
                 probe: dict | None, timing: dict, tokens: dict, rug_pull: str,
                 returned: list[dict] | None = None, returned_counts: dict | None = None, deep: dict | None = None,
                 auth_method: str | None = None, tool_costs: list[dict] | None = None) -> dict:
    """The JSON report (format 1.3), for the CLI and the UI's export.

    `returned` (findings with kind and target) and `returned_counts` come from the UI's
    returned-content checks; None means the content was not checked (the CLI). `deep` is the
    UI's deep scan, {"model", "findings": [{tool, risk, reason}]}. `auth_method` overrides the
    method taken from conn (the UI's SSO connects with a bearer token)."""
    probe_findings = probe_to_findings(probe)
    returned = returned or []
    v = verdict_for(scan["findings"], returned + probe_findings)
    flagged = {f["tool"] for f in scan["findings"] if f.get("tool") and f.get("severity") != "info"}
    if probe is None:
        auth_checks = None
    elif probe.get("supported") and probe.get("checks") is not None and "findings" in probe:
        auth_checks = {"scored": False, "checks": [{k: c.get(k) for k in ("id", "label", "sent", "status", "outcome", "expected", "verdict")}
                                                   for c in probe["checks"]]}
    else:
        auth_checks = {"scored": False, "not_run": probe.get("reason") or "unsupported"}
    grade = poison_grade(scan["overall"])["grade"]
    return {
        "report_format_version": REPORT_FORMAT_VERSION,
        "generated_by": "mcp-tester",
        "mcp_tester_version": version,
        "ruleset_version": RULESET_VERSION,
        "inspected_at": inspected_at,
        "server": {
            "name": server_info.get("name") or None,
            "version": server_info.get("version") or None,
            "protocol": server_info.get("protocol_version") or None,
            "transport": transport,
            "url": sanitize_url_for_report(url),
        },
        "auth_type": AUTH_METHOD_LABELS.get(auth_method or (conn.get("auth") or {}).get("type") or "none",
                                            auth_method or (conn.get("auth") or {}).get("type")),
        "timing": timing,
        "tokens": tokens,
        "readiness": readiness(tools),
        "verdict": {
            "grade": grade, "score": scan["overall"], "level": v["tone"], "title": v["title"], "summary": v["sub"],
            "counts": v["n"], "tools_with_findings": len(flagged), "tools_total": len(tools),
            "resources_total": len(resources), "prompts_total": len(prompts),
        },
        "scan_coverage": {
            "heuristic_categories": HEURISTIC_CATEGORY_COUNT,
            "definitions": {"tools": len(tools), "resources": len(resources), "prompts": len(prompts)},
            "returned_content": ({"tool_results": returned_counts.get("tool-result", 0), "resources": returned_counts.get("resource-content", 0),
                                  "prompts": returned_counts.get("prompt-content", 0), "scored": False}
                                 if returned_counts is not None else {"tool_results": 0, "resources": 0, "prompts": 0, "scored": False,
                                                                      "not_checked": True}),
            "rug_pull": rug_pull,
            "auth_transport": connection_security_summary(conn),
            "auth_checks": auth_checks,
            "deep_scan": f"run (model: {deep['model']})" if deep else "not run",
        },
        "poisoning": {
            "grade": grade, "score": scan["overall"], "scan_type": "heuristic+deep" if deep else "heuristic",
            "deep_scan_model": deep["model"] if deep else None,
            "findings": [report_finding(f) for f in scan["findings"] + probe_findings + returned] + [
                {"severity": (f.get("risk") or "").upper(), "tool": f.get("tool") or None, "target_type": "tool",
                 "target": f.get("tool") or None, "scored": False, "category": "LLM analysis", "description": f.get("reason") or ""}
                for f in (deep or {}).get("findings", []) if f.get("risk") and f.get("risk") != "none"],
        },
        "tools": tool_costs if tool_costs is not None else [{"name": t.get("name"), "token_cost": t.get("estimated_tokens")} for t in tools],
        "disclaimer": disclaimer(version),
    }


def probe_to_findings(probe: dict | None) -> list[dict]:
    """Findings of the active auth checks, shaped like the browser's probeFindings()."""
    return [{"severity": f["severity"], "category": "auth-probe", "tool": None, "kind": "connection",
             "detail": f["detail"], "snippet": f.get("snippet") or "", "probe": True}
            for f in (probe or {}).get("findings") or []]


def _md_cell(s: Any) -> str:
    return re.sub(r"\r?\n", " ", "" if s is None else str(s)).replace("|", "\\|").strip()


def _md_code(s: Any) -> str:
    return "`" + ("" if s is None else str(s)).replace("`", "'") + "`"


def _fmt_num(n: Any) -> str:
    return "—" if n is None else f"{n:,}" if isinstance(n, (int, float)) else str(n)


def _fmt_ms(ms: Any) -> str:
    if ms is None:
        return "—"
    return f"{ms / 1000:.2f} s" if ms >= 1000 else f"{ms} ms"


def render_markdown(report: dict) -> str:
    srv = report["server"]
    vd = report["verdict"]
    cov = report["scan_coverage"]
    lines = [
        f"# MCP Security Report: {srv['name'] or 'Unknown Server'}", "",
        f"- **URL**: {srv['url'] or '—'}",
        f"- **Protocol**: {srv['protocol'] or '—'}",
        f"- **Transport**: {srv['transport'] or '—'}",
        f"- **Server version**: {srv['version'] or '—'}",
        f"- **Auth method**: {report['auth_type']}",
        f"- **Inspected**: {report['inspected_at']}",
        f"- **Generated by**: mcp-tester v{report['mcp_tester_version']} (rules {report['ruleset_version']})", "",
        f"## Verdict: {vd['grade']} ({vd['score']}/100)",
        f"**{vd['title']}**", "", vd["summary"], "",
        f"- Findings: High {vd['counts']['high']} · Medium {vd['counts']['medium']} · Low {vd['counts']['low']}",
        f"- Tools with findings: {vd['tools_with_findings']} of {vd['tools_total']}", "",
        "### Scan coverage",
        f"- Heuristic checks: {cov['heuristic_categories']} categories · "
        + definition_count_text(cov["definitions"]["tools"], cov["definitions"]["resources"], cov["definitions"]["prompts"]),
        ("- Returned content: not checked" if cov["returned_content"].get("not_checked") else
         f"- Returned content (not scored): {_plural(cov['returned_content']['tool_results'], 'tool result')} · "
         f"{_plural(cov['returned_content']['resources'], 'resource')} · {_plural(cov['returned_content']['prompts'], 'prompt')} checked"),
        f"- Rug pull: {cov['rug_pull']}",
        f"- Auth & transport: {cov['auth_transport']}",
    ]
    ac = cov["auth_checks"]
    lines.append("- Active auth checks (not scored): " + (
        "not run" if not ac else f"not run ({_md_cell(ac['not_run'])})" if ac.get("not_run")
        else f"{len(ac['checks'])} run, {sum(1 for c in ac['checks'] if c['verdict'] == 'fail')} failed"))
    if ac and ac.get("checks"):
        lines += ["", "| Active check | Request | Response | Result | Expected |", "|---|---|---|---|---|"]
        for c in ac["checks"]:
            mark = {"ok": "✓", "fail": "✗", "note": "!", "inconclusive": "–"}.get(c["verdict"], "")
            status = f"HTTP {c['status']}" if c.get("status") is not None else "—"
            lines.append(f"| {mark} {_md_cell(c['label'])} | {_md_cell(c['sent'])} | {status} | {_md_cell(c['outcome'])} | {_md_cell(c['expected'])} |")
    lines += [f"- Deep scan: {cov['deep_scan']}", "", "## Security findings"]
    findings = report["poisoning"]["findings"]
    if findings:
        for sev in ("HIGH", "MEDIUM", "LOW", "INFO"):
            group = [f for f in findings if f["severity"] == sev]
            if not group:
                continue
            lines.append(f"### {sev.capitalize()} ({len(group)})")
            for f in group:
                if f["target_type"] == "connection" or not f["target"]:
                    subj = "**Connection**"
                elif f["target_type"] == "tool":
                    subj = _md_code(f["target"])
                else:
                    subj = f"{FINDING_KIND_LABELS.get(f['target_type'], f['target_type'])} {_md_code(f['target'])}"
                lines.append(f"- {subj} · {_md_cell(f['category'])}: {_md_cell(f['description'])}")
                if f.get("evidence"):
                    lines.append(f"  - Evidence: {_md_code(_md_cell(f['evidence']))}")
                if f.get("recommendation"):
                    lines.append(f"  - What to do: {_md_cell(f['recommendation'])}")
            lines.append("")
    else:
        lines += ["No issues found by the heuristic scan. This does not prove the server is safe.", ""]
    tk = report["tokens"]
    lines += [
        "## Server summary",
        f"- Tools: {tk.get('tool_count')}",
        f"- Tool tokens: {_fmt_num(tk.get('tool_tokens'))} (provider: {tk.get('provider', 'generic')})",
        f"- Est. per request: {_fmt_num(tk.get('est_per_request'))}",
        f"- MCP fetch: {_fmt_ms(report['timing'].get('mcp_fetch_ms'))}"
        + (f" / Roundtrip: {_fmt_ms(report['timing']['roundtrip_ms'])}" if report["timing"].get("roundtrip_ms") is not None else ""),
    ]
    if report["readiness"]:
        lines.append(f"- LLM Readiness: {report['readiness']['grade']} ({report['readiness']['score']}/100)")
    scan_note = (f"heuristic + deep scan (Claude API, model: {report['poisoning']['deep_scan_model']})"
                 if report["poisoning"]["scan_type"] == "heuristic+deep" else "heuristic scan")
    lines += [f"- Security score: {report['poisoning']['grade']} ({report['poisoning']['score']}/100), {scan_note}", ""]
    if report["readiness"]:
        lines += ["## LLM Readiness breakdown", "| Dimension | Score | Weight |", "|-----------|-------|--------|"]
        lines += [f"| {_md_cell(d['name'])} | {d['score']} | {js_round(d['weight'] * 100)}% |" for d in report["readiness"]["dimensions"]]
        lines.append("")
    if report["tools"]:
        lines += ["## Tools", "| Tool | Token cost |", "|------|-----------|"]
        lines += [f"| {_md_cell(t['name'])} | ~{_fmt_num(t['token_cost'])} |" for t in report["tools"]]
        lines.append("")
    lines += ["---", "## Disclaimer", report["disclaimer"], ""]
    return "\n".join(lines)


SARIF_LEVEL = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
SARIF_LOCATION = {
    "tool": ("tool", "function"), "resource": ("resource", "resource"), "prompt": ("prompt", "object"),
    "tool-result": ("tool-result", "returnType"), "resource-content": ("resource-content", "resource"),
    "prompt-content": ("prompt-content", "object"),
}


def _sarif_location(f: dict, server_url: str) -> dict:
    loc = SARIF_LOCATION.get(f["target_type"])
    if not loc or not f["target"]:
        return {"name": "connection", "fullyQualifiedName": server_url, "kind": "module"}
    return {"name": f["target"], "fullyQualifiedName": f"{server_url}#{loc[0]}/{f['target']}", "kind": loc[1]}


def render_sarif(report: dict, artifact_uri: str | None = None) -> dict:
    """SARIF 2.1.0. `artifact_uri` (a repository-relative file, e.g. the CLI's config) is added as
    a physical location: GitHub code scanning needs one to show a result."""
    rules: dict[str, dict] = {}

    def rule_for(f: dict) -> str:
        returned = f["target_type"] in RETURNED_CONTENT_KINDS
        rid = f"mcp-tester/{'returned-content-' if returned else ''}{f.get('category_id') or 'llm-analysis'}"
        if rid not in rules:
            g = RETURNED_CONTENT_GUIDANCE if returned else POISON_GUIDANCE.get(f.get("category_id") or "")
            label = f"{'Returned content: ' if returned else ''}{f.get('category') or 'LLM analysis'}"
            rules[rid] = {"id": rid, "name": re.sub(r"[^A-Za-z0-9]+", "", label), "shortDescription": {"text": label},
                          **({"fullDescription": {"text": g["impact"]}, "help": {"text": g["action"]}} if g else {})}
        return rid

    url = report["server"]["url"]
    results = []
    seen: dict[str, int] = {}
    for f in report["poisoning"]["findings"]:
        key = f"{f.get('category_id')}:{f['target_type']}:{f['target'] or ''}"
        seen[key] = seen.get(key, 0) + 1
        location: dict = {"logicalLocations": [_sarif_location(f, url)]}
        if artifact_uri:
            location["physicalLocation"] = {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": 1}}
        props: dict = {"severity": f["severity"].lower()}
        if f.get("evidence"):
            props["evidence"] = f["evidence"]
        if f.get("recommendation"):
            props["recommendation"] = f["recommendation"]
        results.append({
            "ruleId": rule_for(f),
            "level": SARIF_LEVEL.get(f["severity"], "note"),
            "message": {"text": f["description"] or f["category"]},
            "locations": [location],
            # Same finding on the same target keeps its identity across runs, so code scanning
            # tracks it as one alert instead of opening a new one each time.
            "partialFingerprints": {"mcpFinding/v1": f"{key}:{seen[key]}"},
            "properties": props,
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "mcp-tester", "informationUri": "https://github.com/ytkoka/mcp-tester",
                                "version": report["mcp_tester_version"], "rules": list(rules.values())}},
            "automationDetails": {"id": f"mcp-tester/{url}/"},
            "invocations": [{"executionSuccessful": True, "endTimeUtc": report["inspected_at"]}],
            "results": results,
            "properties": {"server": report["server"], "verdict": report["verdict"],
                           "scan_coverage": report["scan_coverage"], "disclaimer": report["disclaimer"]},
        }],
    }

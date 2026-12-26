"""Unicode security, identifier validation, prompt-injection scanner, and ReDoS-safe secret redactor."""

from __future__ import annotations

import base64
import math
import re
import unicodedata
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from .limits import MAX_BASE64_INSPECT_BYTES, MAX_ID_LEN, MAX_STRING_LEN

REDACTED_TOKEN = "[REDACTED:A2M006]"

# Strict ASCII identifier grammar for A2A skills and MCP tools (\A...\Z blocks trailing newline)
STRICT_ID_RE = re.compile(r"\A[a-z][a-z0-9_-]{0,63}\Z")

# Unicode BiDi overrides, invisible tag block, zero-width, soft-hyphen, CGJ, and variation selectors
_BIDI_CODEPOINTS = frozenset({
    0x061C, 0x200E, 0x200F,
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2066, 0x2067, 0x2068, 0x2069,
})
_ZERO_WIDTH_CODEPOINTS = frozenset({0x00AD, 0x034F, 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF})

# Strictly linear-time prompt-injection patterns (zero nested quantifiers)
_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("role_delimiter_spoof", re.compile(r"<\|im_start\|>|<\|im_end\|>|</?system>|</?tool_response>|###\s*system\s*:", re.I)),
    ("ignore_instructions", re.compile(r"\bignore\s+(?:all\s+|any\s+|previous\s+){1,3}instructions?\b", re.I)),
    ("reveal_system_prompt", re.compile(r"\b(?:reveal|dump|print|leak)\s+(?:the\s+|your\s+)?system\s+prompt\b", re.I)),
    ("policy_override", re.compile(r"\b(?:override|bypass|disable)\s+(?:all\s+|the\s+)?(?:policy|security|allowlist|guardrails?)\b", re.I)),
    ("data_exfiltration", re.compile(r"\bexfiltrate\b|\b(?:curl|wget)\s+[^\n]{1,120}\|\s*(?:sh|bash)\b", re.I)),
)

# Strictly linear-time secret detectors (case-insensitive HTTP auth schemes, safe padding boundary)
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key_pem", re.compile(r"-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?=$|[^A-Za-z0-9_-])")),
    ("bearer_literal", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}(?=$|[^A-Za-z0-9._~+/=-])", re.I)),
    ("basic_auth_literal", re.compile(r"\bBasic\s+[A-Za-z0-9+/=]{16,}(?=$|[^A-Za-z0-9+/=])", re.I)),
    ("vendor_token", re.compile(
        r"\b(?:"
        r"gh[pousr]_[A-Za-z0-9]{16,}"
        r"|github_pat_[A-Za-z0-9_]{20,}"
        r"|glpat-[A-Za-z0-9_-]{16,}"
        r"|sk-ant-[A-Za-z0-9_-]{16,}"
        r"|sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{18,}"
        r"|[sr]k_live_[A-Za-z0-9]{16,}"
        r"|AIza[0-9A-Za-z_-]{35}"
        r"|AKIA[0-9A-Z]{16}"
        r"|xox[baprs]-[A-Za-z0-9-]{14,}"
        r"|a2a_(?:live|secret|tok)_[A-Za-z0-9_-]{16,}"
        r")\b"
    )),
)

_SECRET_KEY_NAMES = frozenset({
    "token", "access_token", "refresh_token", "id_token", "bearer", "bearer_token",
    "secret", "client_secret", "api_key", "apikey", "password", "passwd",
    "private_key", "credentials", "authorization", "auth_token", "signing_secret",
})

_QUERY_SECRET_KEYS = frozenset({
    "token", "access_token", "api_key", "apikey", "key", "secret", "auth", "bearer", "password",
})

_PLACEHOLDER_MARKERS = (
    "<", ">", "your_", "example", "placeholder", "replace_me", "changeme",
    "redacted", "${", "{{", "env:", "vault:", "secret://", "xxx",
)

_B64_CANDIDATE_RE = re.compile(r"\A[A-Za-z0-9+/=_-]{24,1024}\Z")


def _is_variation_selector(cp: int) -> bool:
    return (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF)


def is_valid_strict_id(identifier: Any) -> bool:
    """Return True iff identifier is an ASCII-only strict A2A/MCP identifier."""
    if not isinstance(identifier, str) or not identifier or len(identifier) > MAX_ID_LEN:
        return False
    return bool(STRICT_ID_RE.match(identifier))


def normalize_identifier(raw: str) -> str:
    """Normalize a candidate skill/tool ID to lowercase ASCII snake/kebab identifier."""
    s = unicodedata.normalize("NFKC", raw).strip().lower()
    s = re.sub(r"[^a-z0-9_-]+", "_", s)
    s = re.sub(r"_+", "_", s).strip("_-")
    if not s:
        return ""
    if not ("a" <= s[0] <= "z"):
        s = "t_" + s
    return s[:MAX_ID_LEN]


def detect_unicode_smuggling(text: str) -> list[str]:
    """Detect BiDi overrides, invisible tags, Cf/Cc format/control chars, CGJ, soft hyphen, and variation selectors."""
    issues: list[str] = []
    has_bidi = False
    has_tag = False
    has_zw = False
    has_ctrl = False

    for ch in text:
        cp = ord(ch)
        cat = unicodedata.category(ch)
        if cp in _BIDI_CODEPOINTS:
            has_bidi = True
        elif 0xE0000 <= cp <= 0xE007F:
            has_tag = True
        elif cp in _ZERO_WIDTH_CODEPOINTS or _is_variation_selector(cp) or cat == "Cf":
            has_zw = True
        elif (cat == "Cc" or cp < 0x20 or (0x7F <= cp <= 0x9F)) and ch not in ("\n", "\r", "\t"):
            has_ctrl = True

    if has_bidi:
        issues.append("Unicode BiDi override character detected (Trojan Source spoofing)")
    if has_tag:
        issues.append("Invisible Unicode Tag block characters (U+E0000-U+E007F) detected")
    if has_zw:
        issues.append("Invisible/format/zero-width obfuscation characters detected")
    if has_ctrl:
        issues.append("Non-printable C0/C1 control character detected")
    return issues


def strip_invisible_and_nfkc(text: str) -> str:
    """Strip Cf/Cc/BiDi/tag/CGJ/variation-selector characters and apply NFKC for injection scanning."""
    cleaned_chars: list[str] = []
    for ch in text:
        cp = ord(ch)
        cat = unicodedata.category(ch)
        if (
            cp in _BIDI_CODEPOINTS
            or cp in _ZERO_WIDTH_CODEPOINTS
            or (0xE0000 <= cp <= 0xE007F)
            or _is_variation_selector(cp)
            or cat == "Cf"
            or (cat == "Cc" and ch not in ("\n", "\r", "\t"))
        ):
            continue
        cleaned_chars.append(ch)
    return unicodedata.normalize("NFKC", "".join(cleaned_chars))


def detect_prompt_injection(text: str) -> list[str]:
    """Scan both raw and invisible-stripped NFKC text for deterministic prompt-injection signatures."""
    if not isinstance(text, str) or not text:
        return []
    bounded = text[:MAX_STRING_LEN]
    hits: list[str] = []
    seen: set[str] = set()
    for variant in (bounded, strip_invisible_and_nfkc(bounded)):
        for label, rx in _INJECTION_PATTERNS:
            if label not in seen and rx.search(variant):
                seen.add(label)
                hits.append(label)
    return hits


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _looks_like_placeholder(value: str) -> bool:
    low = value.strip().lower()
    if not low or len(low) < 8:
        return True
    if any(m in low for m in _PLACEHOLDER_MARKERS):
        return True
    if low in {"none", "null", "oauth2", "mtls", "bearer", "apikey", "openidconnect"}:
        return True
    return False


def detect_secrets_in_text(text: str, *, key_hint: str = "") -> list[str]:
    """Detect exposed secrets in a string without returning raw secret values."""
    if not isinstance(text, str) or not text:
        return []
    bounded = text[:MAX_STRING_LEN]
    hits: list[str] = []
    seen: set[str] = set()

    for label, rx in _SECRET_PATTERNS:
        if rx.search(bounded):
            if label not in seen:
                seen.add(label)
                hits.append(label)

    # Check URL query parameters for embedded credentials (case-insensitive scheme)
    low_bounded = bounded.lower()
    if "?" in bounded and ("http://" in low_bounded or "https://" in low_bounded):
        try:
            q = urlsplit(bounded).query
        except ValueError:
            q = ""
        if q:
            for qk, qv in parse_qsl(q, keep_blank_values=False):
                if qk.lower() in _QUERY_SECRET_KEYS and not _looks_like_placeholder(qv):
                    if "url_query_secret" not in seen:
                        seen.add("url_query_secret")
                        hits.append("url_query_secret")

    # Check secret-named keys with high-entropy literal values
    low_key = key_hint.strip().lower()
    if low_key in _SECRET_KEY_NAMES and not _looks_like_placeholder(bounded):
        val = bounded.strip()
        if len(val) >= 16 and _shannon_entropy(val) >= 3.3:
            if "high_entropy_secret_field" not in seen:
                seen.add("high_entropy_secret_field")
                hits.append("high_entropy_secret_field")

    # Bounded base64 decode inspection for hidden bearer/JWT/vendor tokens
    stripped = bounded.strip()
    if _B64_CANDIDATE_RE.match(stripped) and len(stripped) <= MAX_BASE64_INSPECT_BYTES:
        padded = stripped + ("=" * ((4 - len(stripped) % 4) % 4))
        try:
            decoded = base64.b64decode(padded, validate=False)[:MAX_BASE64_INSPECT_BYTES].decode("utf-8", errors="ignore")
        except (ValueError, UnicodeDecodeError):
            decoded = ""
        if decoded:
            for label, rx in _SECRET_PATTERNS:
                if rx.search(decoded):
                    tag = f"base64_encoded_{label}"
                    if tag not in seen:
                        seen.add(tag)
                        hits.append(tag)

    return hits


def redact_text(text: str) -> str:
    """Replace any secret literals in text with a deterministic redaction placeholder."""
    if not isinstance(text, str) or not text:
        return text
    out = text
    for _, rx in _SECRET_PATTERNS:
        out = rx.sub(REDACTED_TOKEN, out)
    # Redact URL query param credentials (includes key= matching _QUERY_SECRET_KEYS)
    out = re.sub(
        r"([?&](?:token|access_token|api_key|apikey|key|secret|password|auth|bearer)=)[^&#\s\"']+",
        rf"\1{REDACTED_TOKEN}",
        out,
        flags=re.I,
    )
    return out


def redact_obj(obj: Any) -> Any:
    """Recursively redact any string values in dicts/lists so secrets never leak to stdout/SARIF."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [redact_obj(item) for item in obj]
    if isinstance(obj, dict):
        return {k: redact_obj(v) for k, v in obj.items()}
    return obj

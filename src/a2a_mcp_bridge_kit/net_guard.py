"""Pure offline SSRF, URL authority, IP obfuscation, and TLS policy validator (zero DNS/network I/O)."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from .limits import MAX_URL_LEN

# Explicit RFC / Cloud Metadata / Carrier-Grade NAT deny CIDRs
_DENY_NETS_V4 = (
    ipaddress.IPv4Network("0.0.0.0/8"),          # Unspecified / "this network"
    ipaddress.IPv4Network("10.0.0.0/8"),         # RFC1918 private
    ipaddress.IPv4Network("100.64.0.0/10"),      # CGNAT / Alibaba Cloud metadata (100.100.100.200)
    ipaddress.IPv4Network("127.0.0.0/8"),        # Loopback
    ipaddress.IPv4Network("169.254.0.0/16"),     # Link-local / AWS/GCP/Azure metadata (169.254.169.254)
    ipaddress.IPv4Network("172.16.0.0/12"),      # RFC1918 private
    ipaddress.IPv4Network("192.0.0.0/24"),       # IETF protocol assignments
    ipaddress.IPv4Network("192.0.2.0/24"),       # TEST-NET-1
    ipaddress.IPv4Network("192.88.99.0/24"),     # 6to4 relay anycast
    ipaddress.IPv4Network("192.168.0.0/16"),     # RFC1918 private
    ipaddress.IPv4Network("198.18.0.0/15"),      # Benchmarking
    ipaddress.IPv4Network("198.51.100.0/24"),    # TEST-NET-2
    ipaddress.IPv4Network("203.0.113.0/24"),     # TEST-NET-3
    ipaddress.IPv4Network("224.0.0.0/4"),        # Multicast
    ipaddress.IPv4Network("240.0.0.0/4"),        # Reserved / broadcast
)

_DENY_NETS_V6 = (
    ipaddress.IPv6Network("::/96"),              # Unspecified / loopback / IPv4-compatible IPv6
    ipaddress.IPv6Network("::1/128"),            # Loopback
    ipaddress.IPv6Network("64:ff9b::/96"),       # NAT64 well-known prefix
    ipaddress.IPv6Network("100::/64"),           # Discard-only
    ipaddress.IPv6Network("2001:db8::/32"),      # Documentation
    ipaddress.IPv6Network("fc00::/7"),           # Unique local (includes fd00:ec2::254)
    ipaddress.IPv6Network("fe80::/10"),          # Link-local
    ipaddress.IPv6Network("ff00::/8"),           # Multicast
)

_BLOCKED_EXACT_HOSTS = frozenset({
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "instance-data.ec2.internal",
    "kubernetes",
    "kubernetes.default",
    "kubernetes.default.svc",
    "host.docker.internal",
    "gateway.docker.internal",
})

_BLOCKED_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".home.arpa",
    ".lan",
    ".corp",
    ".intranet",
    ".cluster.local",
    ".svc.cluster.local",
)

_CTRL_OR_WS_RE = re.compile(r"[\x00-\x20\x7f-\x9f]")
_TEMPLATE_IN_AUTH_RE = re.compile(r"(\$\{|\{\{|\{|\})")
_HOSTNAME_LABEL_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_HEX_OCT_DEC_TOKEN_RE = re.compile(r"\A(?:0[xX][0-9a-fA-F]+|0[0-7]+|[0-9]+)\Z")


@dataclass(frozen=True)
class UrlFinding:
    rule_id: str
    severity: str
    message: str
    evidence: str


def _parse_obfuscated_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Detect decimal integer, hex, octal, and shortened dotted IPv4 forms accepted by OS resolvers."""
    if not host or ":" in host:
        return None
    parts = host.split(".")
    if not (1 <= len(parts) <= 4):
        return None
    if not all(_HEX_OCT_DEC_TOKEN_RE.match(p) for p in parts):
        return None

    nums: list[int] = []
    for p in parts:
        try:
            if p.lower().startswith("0x"):
                val = int(p, 16)
            elif len(p) > 1 and p.startswith("0"):
                val = int(p, 8)
            else:
                val = int(p, 10)
        except ValueError:
            return None
        if val < 0:
            return None
        nums.append(val)

    if len(nums) == 1:
        ip_int = nums[0]
        if ip_int > 0xFFFFFFFF:
            return None
        return ipaddress.IPv4Address(ip_int)
    if len(nums) == 2:
        if nums[0] > 0xFF or nums[1] > 0xFFFFFF:
            return None
        return ipaddress.IPv4Address((nums[0] << 24) | nums[1])
    if len(nums) == 3:
        if nums[0] > 0xFF or nums[1] > 0xFF or nums[2] > 0xFFFF:
            return None
        return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | nums[2])
    if any(n > 0xFF for n in nums):
        return None
    return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3])


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> tuple[bool, str]:
    """Check IPv4/IPv6 and unwrapped IPv4-mapped/6to4/Teredo/NAT64 addresses against deny CIDRs."""
    candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ip_obj]
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            candidates.append(ip_obj.ipv4_mapped)
        if ip_obj.sixtofour is not None:
            candidates.append(ip_obj.sixtofour)
        if ip_obj.teredo is not None:
            candidates.extend(ip_obj.teredo)
        # Unwrap RFC 6052 well-known NAT64 prefix 64:ff9b::/96
        if ip_obj in ipaddress.IPv6Network("64:ff9b::/96"):
            candidates.append(ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF))

    for cand in candidates:
        if isinstance(cand, ipaddress.IPv4Address):
            if str(cand) in {"169.254.169.254", "169.254.170.2", "100.100.100.200"}:
                return True, f"Cloud metadata IP literal blocked ({cand})"
            for net in _DENY_NETS_V4:
                if cand in net:
                    return True, f"Non-public/private IPv4 literal blocked ({cand} in {net})"
            if not cand.is_global:
                return True, f"Non-global IPv4 address blocked ({cand})"
        else:
            if str(cand) == "fd00:ec2::254":
                return True, "AWS EC2 IPv6 metadata literal blocked (fd00:ec2::254)"
            for net in _DENY_NETS_V6:
                if cand in net:
                    return True, f"Non-public/private IPv6 literal blocked ({cand} in {net})"
            if not cand.is_global:
                return True, f"Non-global IPv6 address blocked ({cand})"
    return False, ""


def validate_endpoint_url(
    raw_url: Any,
    *,
    field_label: str = "url",
    allow_ip_literals: bool = False,
    allowed_domains: list[str] | None = None,
) -> tuple[list[UrlFinding], str | None]:
    """Validate an A2A/webhook/auth URL strictly offline.

    Returns (findings, normalized_host_or_None).
    """
    findings: list[UrlFinding] = []
    if not isinstance(raw_url, str) or not raw_url.strip():
        findings.append(UrlFinding("A2M001", "CRITICAL", f"Missing or non-string {field_label}", str(field_label)))
        return findings, None

    url = raw_url.strip()
    if len(url) > MAX_URL_LEN:
        findings.append(UrlFinding("A2M005", "HIGH", f"{field_label} exceeds {MAX_URL_LEN} char limit", f"len={len(url)}"))
        return findings, None

    if _CTRL_OR_WS_RE.search(url):
        findings.append(UrlFinding("A2M003", "CRITICAL", f"{field_label} contains control characters or whitespace", field_label))
        return findings, None

    if "\\" in url:
        findings.append(UrlFinding("A2M003", "CRITICAL", f"{field_label} contains backslash authority-confusion character", field_label))
        return findings, None

    try:
        parsed = urlsplit(url)
    except ValueError:
        findings.append(UrlFinding("A2M003", "CRITICAL", f"{field_label} failed strict RFC 3986 URL parsing", field_label))
        return findings, None

    scheme = (parsed.scheme or "").lower()
    if scheme != "https":
        findings.append(
            UrlFinding(
                "A2M002",
                "CRITICAL",
                f"{field_label} must use https:// (found {scheme or 'missing-scheme'}://)",
                f"scheme={scheme or 'none'}",
            )
        )

    if not parsed.netloc:
        findings.append(UrlFinding("A2M003", "CRITICAL", f"{field_label} missing network authority/host", field_label))
        return findings, None

    if parsed.fragment:
        findings.append(UrlFinding("A2M003", "CRITICAL", f"{field_label} must not contain URL fragments", field_label))

    # Reject userinfo@ confusion before host extraction
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        findings.append(
            UrlFinding(
                "A2M003",
                "CRITICAL",
                f"{field_label} contains embedded userinfo (@) in URL authority (SSRF/credential leak vector)",
                field_label,
            )
        )
        return findings, None

    if _TEMPLATE_IN_AUTH_RE.search(parsed.netloc) or _TEMPLATE_IN_AUTH_RE.search(scheme):
        findings.append(
            UrlFinding(
                "A2M003",
                "CRITICAL",
                f"{field_label} contains unvalidated template placeholder in scheme/authority",
                field_label,
            )
        )
        return findings, None

    # Validate explicit port strictly
    try:
        port = parsed.port
    except ValueError:
        findings.append(UrlFinding("A2M003", "CRITICAL", f"{field_label} has malformed port", field_label))
        return findings, None

    if port is not None and not (1 <= port <= 65535):
        findings.append(UrlFinding("A2M003", "CRITICAL", f"{field_label} port out of range: {port}", f"port={port}"))
        return findings, None

    raw_host = parsed.hostname
    if not raw_host:
        findings.append(UrlFinding("A2M003", "CRITICAL", f"{field_label} missing hostname", field_label))
        return findings, None

    # Reject IPv6 zone identifiers (%eth0 / %25eth0)
    if "%" in raw_host or "%" in parsed.netloc:
        findings.append(
            UrlFinding(
                "A2M003",
                "CRITICAL",
                f"{field_label} contains percent-encoded authority or IPv6 zone ID",
                field_label,
            )
        )
        return findings, None

    # Strip trailing FQDN dot(s) so 'localhost.' cannot bypass 'localhost'
    norm_host = raw_host.rstrip(".").lower()
    if not norm_host:
        findings.append(UrlFinding("A2M003", "CRITICAL", f"{field_label} resolves to empty hostname", field_label))
        return findings, None

    # Try direct IP parsing (IPv4 or IPv6)
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        ip_obj = ipaddress.ip_address(norm_host)
    except ValueError:
        ip_obj = _parse_obfuscated_ipv4(norm_host)

    if ip_obj is not None:
        blocked, reason = _is_blocked_ip(ip_obj)
        if blocked:
            findings.append(UrlFinding("A2M003", "CRITICAL", f"{field_label}: {reason}", f"host={norm_host}"))
            return findings, norm_host
        if not allow_ip_literals:
            findings.append(
                UrlFinding(
                    "A2M003",
                    "CRITICAL",
                    f"{field_label}: raw IP literals are disallowed for federated HTTPS endpoints (use TLS hostname)",
                    f"host={norm_host}",
                )
            )
        return findings, norm_host

    # Normalize IDN/punycode for hostname inspection
    try:
        ascii_host = norm_host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        findings.append(UrlFinding("A2M003", "CRITICAL", f"{field_label} contains invalid IDNA hostname", field_label))
        return findings, None

    if ascii_host in _BLOCKED_EXACT_HOSTS or any(ascii_host.endswith(sfx) for sfx in _BLOCKED_HOST_SUFFIXES):
        findings.append(
            UrlFinding(
                "A2M003",
                "CRITICAL",
                f"{field_label} targets reserved/internal/metadata hostname ({ascii_host})",
                f"host={ascii_host}",
            )
        )
        return findings, ascii_host

    if "." not in ascii_host:
        findings.append(
            UrlFinding(
                "A2M003",
                "CRITICAL",
                f"{field_label} uses single-label internal hostname ({ascii_host})",
                f"host={ascii_host}",
            )
        )
        return findings, ascii_host

    labels = ascii_host.split(".")
    if any(not _HOSTNAME_LABEL_RE.match(lbl) for lbl in labels):
        findings.append(
            UrlFinding(
                "A2M003",
                "CRITICAL",
                f"{field_label} contains malformed DNS label ({ascii_host})",
                f"host={ascii_host}",
            )
        )
        return findings, ascii_host

    if allowed_domains is not None:
        clean_allowed = [d.strip().lower().rstrip(".") for d in allowed_domains if isinstance(d, str) and d.strip()]
        if not clean_allowed:
            findings.append(
                UrlFinding(
                    "A2M008",
                    "CRITICAL",
                    f"{field_label} domain allowlist is empty",
                    f"host={ascii_host}",
                )
            )
        else:
            matched = any(
                ascii_host == dom or (not dom.startswith("*") and ascii_host.endswith("." + dom))
                for dom in clean_allowed
            )
            if not matched:
                findings.append(
                    UrlFinding(
                        "A2M008",
                        "CRITICAL",
                        f"{field_label} host ({ascii_host}) is not in explicit callback domain allowlist",
                        f"host={ascii_host}",
                    )
                )

    return findings, ascii_host

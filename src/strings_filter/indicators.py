"""Independent indicator detectors with strict validation for forensic string triage."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from strings_filter.models import IndicatorMatch

ALL_INDICATOR_TYPES = (
    "urls",
    "ips",
    "paths",
    "emails",
    "domains",
    "registry",
    "extensions",
    "config_keys",
)

# URLs: http:// or https:// followed by valid URL body
_URL_RE = re.compile(
    r"https?://(?:[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+)",
    re.IGNORECASE,
)

# IPv4 candidate with strict digit boundaries
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")

# IPv6 candidate (bracketed or unbracketed colon-hex groups, >=2 colons)
_IPV6_RE = re.compile(
    r"(?<![0-9A-Fa-f:])\[?([0-9A-Fa-f:]{2,39})\]?(?![0-9A-Fa-f:])"
)

# File paths
_UNC_PATH_RE = re.compile(r"\\\\[A-Za-z0-9_.-]+\\[A-Za-z0-9_.$\-\\ ]+")
_WIN_PATH_RE = re.compile(
    r"(?:[A-Za-z]:[\\/]|%(?:APPDATA|LOCALAPPDATA|TEMP|TMP|USERPROFILE|SYSTEMROOT|WINDIR|PROGRAMFILES)%[\\/])"
    r"[A-Za-z0-9_.\-\\/: ]+",
    re.IGNORECASE,
)
_LINUX_PATH_RE = re.compile(
    r"(?<![:/A-Za-z0-9_.])/(?:etc|usr|var|tmp|opt|home|root|bin|sbin|lib|lib64|dev|proc|sys|mnt|media|run|boot|srv|app|data)"
    r"(?:/[A-Za-z0-9._+\-@]+)*/?"
    r"|(?<![:/A-Za-z0-9_.])/[A-Za-z0-9._+\-]+(?:/[A-Za-z0-9._+\-@]+)+/?"
)
_REL_PATH_RE = re.compile(
    r"(?:(?<=\s)|^)\.\.?[\\/][A-Za-z0-9_.\-\\/]+"
)

# Emails & domains
_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+\-]+@(?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,24}\b"
)
_DOMAIN_RE = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b"
)

# Windows Registry keys
_REGISTRY_RE = re.compile(
    r"\b(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKEY_CURRENT_CONFIG|"
    r"HKLM|HKCU|HKCR|HKU|HKCC)\\[A-Za-z0-9_.\-\\ ]+",
    re.IGNORECASE,
)

# Notable binary, script, archive, and config file extensions
_NOTABLE_EXTENSIONS = {
    "exe", "dll", "sys", "drv", "ocx", "cpl", "scr", "msi",
    "so", "elf", "ko", "dylib", "apk", "dex", "jar", "war",
    "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "hta",
    "sh", "bash", "zsh", "py", "pl", "rb", "php",
    "json", "yaml", "yml", "xml", "ini", "conf", "cfg", "toml", "env",
    "pem", "key", "crt", "cer", "pfx", "p12",
    "zip", "rar", "7z", "tar", "gz", "bz2", "xz", "cab", "iso",
    "db", "sqlite", "sqlite3", "sql", "bak", "dmp", "log",
}
_EXT_RE = re.compile(r"\b[A-Za-z0-9_\-]+\.([A-Za-z0-9]{1,8})\b")

# Common configuration / secret key indicators
_CONFIG_KEY_RE = re.compile(
    r"(?:\b(?:API_KEY|API_SECRET|SECRET_KEY|ACCESS_KEY|AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|"
    r"PRIVATE_KEY|PASSWORD|PASSWD|AUTH_TOKEN|ACCESS_TOKEN|REFRESH_TOKEN|CLIENT_SECRET|"
    r"DATABASE_URL|CONNECTION_STRING|DB_PASS|JWT_SECRET|BEARER_TOKEN)\b\s*[:=]?|"
    r"\bjdbc:[a-z0-9]+:|\bBearer\s+[A-Za-z0-9._\-]{8,})",
    re.IGNORECASE,
)


def detect_urls(text: str) -> list[IndicatorMatch]:
    """Detect valid HTTP and HTTPS URLs inside ``text``."""
    hits: list[IndicatorMatch] = []
    for m in _URL_RE.finditer(text):
        candidate = m.group(0).rstrip(".,;:\"'`)>]")
        parsed = urlparse(candidate)
        if parsed.scheme.lower() in ("http", "https") and parsed.netloc:
            host = parsed.hostname
            if host:
                hits.append(IndicatorMatch(category="urls", value=candidate, sub_type=parsed.scheme.lower()))
    return hits


def detect_ips(text: str, include_ipv6: bool = True) -> list[IndicatorMatch]:
    """Detect and strictly validate IPv4 (and optionally IPv6) addresses."""
    hits: list[IndicatorMatch] = []
    seen: set[str] = set()

    for m in _IPV4_RE.finditer(text):
        candidate = m.group(0)
        try:
            addr = ipaddress.IPv4Address(candidate)
        except ipaddress.AddressValueError:
            continue
        norm = str(addr)
        if norm not in seen:
            seen.add(norm)
            hits.append(IndicatorMatch(category="ips", value=candidate, sub_type="ipv4"))

    if include_ipv6:
        for m in _IPV6_RE.finditer(text):
            candidate = m.group(1)
            if candidate.count(":") < 2:
                continue
            # Avoid matching simple time/hex strings without compressed or multi-group IPv6 shape
            if not any(ch in candidate for ch in "0123456789abcdefABCDEF"):
                continue
            try:
                addr6 = ipaddress.IPv6Address(candidate)
            except ipaddress.AddressValueError:
                continue
            if candidate == "::":
                continue
            norm6 = str(addr6)
            if norm6 not in seen:
                seen.add(norm6)
                hits.append(IndicatorMatch(category="ips", value=candidate, sub_type="ipv6"))

    return hits


def detect_paths(text: str) -> list[IndicatorMatch]:
    """Detect Linux, Windows, UNC, and relative file paths."""
    hits: list[IndicatorMatch] = []
    seen: set[tuple[str, str]] = set()

    # Mask URLs so URL paths like https://example.com/api/v1 are not reported as Linux paths
    masked = _URL_RE.sub(lambda m: " " * len(m.group(0)), text)

    for sub_type, pattern in (
        ("unc", _UNC_PATH_RE),
        ("windows", _WIN_PATH_RE),
        ("linux", _LINUX_PATH_RE),
        ("relative", _REL_PATH_RE),
    ):
        for m in pattern.finditer(masked):
            val = m.group(0).strip()
            if len(val) < 3:
                continue
            key = (sub_type, val)
            if key not in seen:
                seen.add(key)
                hits.append(IndicatorMatch(category="paths", value=val, sub_type=sub_type))
    return hits


def detect_emails(text: str) -> list[IndicatorMatch]:
    hits: list[IndicatorMatch] = []
    for m in _EMAIL_RE.finditer(text):
        hits.append(IndicatorMatch(category="emails", value=m.group(0)))
    return hits


def detect_domains(text: str) -> list[IndicatorMatch]:
    hits: list[IndicatorMatch] = []
    seen: set[str] = set()
    for m in _DOMAIN_RE.finditer(text):
        candidate = m.group(0)
        tld = candidate.rsplit(".", 1)[-1].lower()
        if tld in _NOTABLE_EXTENSIONS:
            continue
        if candidate.lower() not in seen:
            seen.add(candidate.lower())
            hits.append(IndicatorMatch(category="domains", value=candidate))
    return hits


def detect_registry_paths(text: str) -> list[IndicatorMatch]:
    hits: list[IndicatorMatch] = []
    for m in _REGISTRY_RE.finditer(text):
        hits.append(IndicatorMatch(category="registry", value=m.group(0).strip()))
    return hits


def detect_extensions(text: str) -> list[IndicatorMatch]:
    hits: list[IndicatorMatch] = []
    seen: set[str] = set()
    for m in _EXT_RE.finditer(text):
        ext = m.group(1).lower()
        if ext in _NOTABLE_EXTENSIONS:
            tok = m.group(0)
            if tok not in seen:
                seen.add(tok)
                hits.append(IndicatorMatch(category="extensions", value=tok, sub_type=f".{ext}"))
    return hits


def detect_config_keys(text: str) -> list[IndicatorMatch]:
    hits: list[IndicatorMatch] = []
    for m in _CONFIG_KEY_RE.finditer(text):
        hits.append(IndicatorMatch(category="config_keys", value=m.group(0).strip()))
    return hits


def detect_indicators(
    text: str,
    enabled_types: set[str] | None = None,
    include_ipv6: bool = True,
) -> list[IndicatorMatch]:
    """Run selected indicator detectors on an extracted string."""
    active = enabled_types if enabled_types is not None else set(ALL_INDICATOR_TYPES)
    matches: list[IndicatorMatch] = []

    if "urls" in active:
        matches.extend(detect_urls(text))
    if "ips" in active:
        matches.extend(detect_ips(text, include_ipv6=include_ipv6))
    if "paths" in active:
        matches.extend(detect_paths(text))
    if "emails" in active:
        matches.extend(detect_emails(text))
    if "domains" in active:
        matches.extend(detect_domains(text))
    if "registry" in active:
        matches.extend(detect_registry_paths(text))
    if "extensions" in active:
        matches.extend(detect_extensions(text))
    if "config_keys" in active:
        matches.extend(detect_config_keys(text))

    return matches

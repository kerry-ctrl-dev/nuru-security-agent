from __future__ import annotations
from nuru_defs import *
from nuru_defs import _RULES, _finding

def extract_indicators(text: str) -> list[Indicator]:
    """Extract literal IOCs only; never resolve, fetch, or validate them online."""
    text = text[:MAX_INPUT_CHARS]
    found: list[Indicator] = []
    seen: set[tuple[str, str]] = set()
    patterns = [
        ("URL", re.compile(r"(?i)\bhttps?://[^\s<>\"']{1,250}")),
        ("email", re.compile(r"(?i)\b[A-Z0-9._%+-]{1,64}@[A-Z0-9.-]{1,190}\.[A-Z]{2,24}\b")),
        ("IPv4", re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")),
        ("domain", re.compile(r"(?i)(?<![@\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|info|biz|co|io|dev|app|xyz|ru|cn|uk|ke|site|top|online|support)\b")),
        ("SHA-256", re.compile(r"(?i)\b[a-f0-9]{64}\b")),
        ("MD5", re.compile(r"(?i)\b[a-f0-9]{32}\b")),
    ]
    for kind, pattern in patterns:
        for match in pattern.finditer(text):
            value = match.group(0).rstrip(".,;:!?) ]}")
            if kind == "IPv4":
                try:
                    ipaddress.ip_address(value)
                except ValueError:
                    continue
            key = (kind, value.lower())
            if key not in seen:
                seen.add(key)
                line = text.count("\n", 0, match.start()) + 1
                found.append(Indicator(kind, value, f"line {line}"))
    return found


def redact_text(text: str) -> str:
    """Best-effort secret/PII masking for previews and exported evidence."""
    out = text[:MAX_INPUT_CHARS]
    out = re.sub(r"(?i)\b(password|passwd|token|api[_ -]?key|secret|authorization)\s*[:=]\s*[^\s,;]+", r"\1=[REDACTED]", out)
    out = re.sub(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*", "Bearer [REDACTED]", out)
    out = re.sub(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b", "[EMAIL REDACTED]", out)
    out = re.sub(r"\b(?:\d[ -]*?){13,19}\b", "[NUMBER REDACTED]", out)
    return out


def analyze_text(text: str) -> list[Finding]:
    """Apply offline, explainable heuristics; supplied text is never executed/fetched."""
    text = text[:MAX_INPUT_CHARS]
    findings: list[Finding] = []
    for category, severity, pattern, why in _RULES:
        match = re.search(pattern, text, re.I | re.S)
        if match:
            findings.append(_finding(category, severity, why, match.group(0)))
    lines = [line for line in text.splitlines() if line.strip()]
    failed = [line for line in lines if re.search(r"\b(failed|failure|invalid password|authentication failure|login denied|failed login|invalid user)\b", line, re.I)]
    succeeded = [line for line in lines if re.search(r"\b(accepted password|login successful|authentication success|logged in|session opened|login accepted)\b", line, re.I)]
    auth_lines = failed + succeeded
    auth_ips: list[str] = []
    for line in auth_lines:
        for raw in re.findall(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])", line):
            try:
                ipaddress.ip_address(raw)
                auth_ips.append(raw)
            except ValueError:
                pass
    unique_ips = list(dict.fromkeys(auth_ips))
    signals = []
    if len(failed) >= 3:
        signals.append(("Repeated failed sign-in entries", f"{len(failed)} failed authentication entries were supplied."))
    if failed and succeeded:
        signals.append(("Success alongside failures", "The excerpt includes both failed and successful sign-ins; check account, timestamps, and order."))
    if len(unique_ips) >= 2 and auth_lines:
        signals.append(("Multiple source IPs", f"Sign-in text contains {len(unique_ips)} distinct IPv4 addresses; no reputation or location lookup was performed."))
    failed_ips: list[str] = []
    for line in failed:
        for raw in re.findall(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])", line):
            try:
                ipaddress.ip_address(raw)
                failed_ips.append(raw)
            except ValueError:
                pass
    if len(failed_ips) >= 3 and len(set(failed_ips)) == 1:
        signals.append(("Repeated source in failed logins", f"The failed sign-in entries include {len(failed_ips)} references to one address; verify whether expected."))
    for title, why in signals:
        evidence = next((line for line in lines if line in auth_lines), lines[0] if lines else "")
        findings.append(_finding("Login-log anomaly", "Review", f"{title}: {why}", evidence))
    result, seen = [], set()
    for finding in findings:
        key = finding.category, finding.explanation
        if key not in seen:
            seen.add(key)
            result.append(finding)
    return result


def build_report(text: str, redact: bool = False) -> dict:
    text = text[:MAX_INPUT_CHARS]
    clean = redact_text(text) if redact else text
    # Avoid leaking original evidence when redaction is selected.
    findings = analyze_text(text)
    if redact:
        findings = [Finding(f.category, f.severity, f.explanation, redact_text(f.evidence)) for f in findings]
    return {
        "product": "Nuru", "report_version": 1,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "review_only": True,
        "input": {"characters": len(text), "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(), "redacted_preview": clean[:1200]},
        "summary": {"finding_count": len(findings), "severity_counts": {level: sum(f.severity == level for f in findings) for level in SEVERITY_ORDER}},
        "findings": [asdict(f) for f in findings],
        "indicators": [{**asdict(i), "value": redact_text(i.value) if redact else i.value} for i in extract_indicators(text)],
        "limitations": ["Heuristic text review only; not proof of compromise or safety.", "Indicators are extracted literally and never checked against external sources.", "No input is executed, fetched, or uploaded."],
    }



# Nuru — local defensive security review

Nuru is a small, offline-first Python application for reviewing text you choose to paste: suspicious messages and instructions, update/payment scams, and authentication-log excerpts. Its transparent heuristics report possible indicators, extract literal IOCs, and can export a JSON review. Optional Ollama is a local, non-authoritative second opinion. No dependencies beyond Python's standard library are required.

## What it can and cannot do

- **Review aid only.** Nuru does not protect devices, detect compromise, block attacks, verify messages, or guarantee detections. A clean result is not proof that text or a system is safe.
- It analyzes only the text explicitly provided to it (up to 12,000 characters). It does not monitor files, accounts, networks, or other people; automatically ingest logs; scan hosts; execute commands; open/resolve/fetch links; check reputation; upload data; or take action.
- Rules cover instruction override attempts, credential phishing, fake security updates, disabling protections, privileged execution requests, link pressure, payment redirection, suspicious attachments, and basic login-log patterns. Matches are heuristics and can miss threats or produce false positives.
- IOC extraction recognizes literal URLs, email addresses, common domain suffixes, valid IPv4 addresses, MD5 and SHA-256 strings. IOCs are not checked, resolved, enriched, or acted on.
- Redaction is optional and best-effort; it masks common `password=...`, token/API-key/secret assignments, bearer tokens, email addresses, and card-like numbers in report previews/evidence. It is not a DLP guarantee. Reports include a SHA-256 digest of the original text, which may itself be sensitive. Keep secrets and real personal information out whenever possible.
- The latest report exists in memory only while the server process is running and can be downloaded as JSON at `/report.json`; it is not written to disk. Export may contain the reviewed content (or redacted preview), indicators, and evidence. Treat the file as sensitive.
- Server binds only to `127.0.0.1:8765`, rejects non-local Host/Origin and cross-site fetch requests, has no CORS endpoint, escapes HTML output, applies security headers, and limits request size. Do not expose, proxy, or port-forward it.
- Optional AI is disabled unless explicitly configured. When enabled, Ollama receives the review text only at fixed `127.0.0.1:11434`; it has no tools, cloud fallback, or authority to act. Redaction applies before sending if selected. Model output can be wrong.

## Run

Requirements: Python 3.10+; no pip installs.

```sh
cd /path/to/nuru-agent
python3 agent.py
```

On the same computer, open `http://127.0.0.1:8765`, paste text and choose **Review locally**. The browser page displays observations and indicators. Select **Redact** to reduce common sensitive data in evidence, preview, and export. Use **Download latest JSON report** after a review. Stop with Ctrl+C.

For a local model second opinion, install/run Ollama yourself and make a model available locally first (this may require internet separately):

```sh
ollama pull llama3.2
python3 agent.py --ollama-model llama3.2
```

Choose the checkbox per review. Nuru uses only the fixed local Ollama API; it accepts no custom model endpoint and will not fall back to a cloud service. If unavailable, offline rules still run. Do not enable this if the local Ollama service is not trusted.

## Tests

```sh
python3 -m unittest -v
```

Tests use only Python's standard library and synthetic sample data. The supplied `sample.txt` contains reserved example IP addresses, not real incident evidence.

## Safe and responsible use

Use only with text you are authorized to review, preferably synthetic or appropriately sanitized examples. Do not use it to access other users' data, investigate people, scan systems, or make high-impact decisions. Preserve original evidence securely if conducting an authorized investigation; Nuru's short excerpts and heuristics are not forensic evidence. Follow your organization's incident-response process and escalate credible concerns to an authorized security professional. No data is intentionally retained after the process exits unless you choose to save an exported report yourself.

## Files

- `agent.py` — loopback-only server and request protections.
- `nuru_defs.py`, `nuru_core.py`, `nuru_ui.py` — defensive rules, analysis and local interface.
- `test_agent.py`, `test_security.py` — regression and feature tests (`unittest`).
- `sample.txt` — synthetic demonstration text only.

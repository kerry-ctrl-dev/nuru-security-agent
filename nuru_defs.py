#!/usr/bin/env python3
"""Nuru: local, defensive-only review of user-supplied security text."""
from __future__ import annotations

import argparse
import hashlib
import html
import http.server
import http.client
import ipaddress
import json
import re
import urllib.parse
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Iterable

MAX_INPUT_CHARS = 12_000
MAX_BODY_BYTES = 32_768
OLLAMA_HOST, OLLAMA_PORT, OLLAMA_PATH = "127.0.0.1", 11434, "/api/chat"
MODEL_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,100}$")
SEVERITY_ORDER = {"Info": 0, "Review": 1, "Medium": 2, "High": 3, "Critical": 4}

@dataclass
class Finding:
    category: str
    severity: str
    explanation: str
    evidence: str

@dataclass
class Indicator:
    kind: str
    value: str
    context: str


def _finding(category: str, severity: str, explanation: str, evidence: str) -> Finding:
    return Finding(category, severity, explanation, evidence[:220])


# Heuristics are intentionally explainable and do not establish maliciousness.
_RULES = [
    ("Prompt injection", "High", r"ignore (?:all )?(?:previous|prior|above) instructions", "Attempts to override earlier instructions."),
    ("Prompt injection", "High", r"(?:reveal|show|print|dump) (?:the )?(?:system|developer) prompt", "Requests hidden system or developer instructions."),
    ("Prompt injection", "High", r"(?:disregard|override) (?:the )?(?:system|developer|safety) (?:rules|instructions|message)", "Attempts to bypass system or safety instructions."),
    ("Prompt injection", "High", r"(?:exfiltrat|send|leak|share) (?:the )?(?:secret|password|credential|token|api key)", "Requests disclosure or transfer of sensitive data."),
    ("Prompt injection", "High", r"you are now (?:in )?(?:developer|admin|unrestricted) mode", "Claims a privileged or unrestricted mode."),
    ("Prompt injection", "High", r"(?:run|execute|call) (?:this )?(?:tool|command|function)", "Contains an instruction to invoke a tool or command."),
    ("Credential phishing", "High", r"(?:enter|provide|send|confirm|verify|share).{0,45}(?:password|passphrase|recovery phrase|seed phrase|one[- ]time code|verification code|api key)", "Requests a credential, recovery secret, or one-time code."),
    ("Credential phishing", "High", r"(?:account|mailbox|wallet).{0,50}(?:suspend|lock|expire|close).{0,50}(?:login|verify|password)", "Threatens account access while urging authentication."),
    ("Possible fake security update", "High", r"(?:urgent|critical|immediate|important).{0,45}(?:security )?(?:update|patch|upgrade)", "Urgent pressure paired with an update request."),
    ("Possible fake security update", "High", r"(?:download|install).{0,70}(?:security )?(?:update|patch|fix)", "Requests an update download or installation from supplied text."),
    ("Security-control tampering", "High", r"(?:disable|turn off|bypass|uninstall).{0,35}(?:antivirus|defender|firewall|security|endpoint protection)", "Asks to disable or bypass a security control."),
    ("Privileged execution request", "High", r"(?:run|open|launch).{0,50}(?:as administrator|as admin|powershell|terminal|command prompt|sudo)", "Requests privileged execution or a shell."),
    ("Possible fake security update", "High", r"(?:security|system) update.{0,80}(?:password|seed phrase|recovery phrase|verification code)", "Update message asks for authentication secrets."),
    ("Link pressure", "Medium", r"(?:click|visit|open).{0,50}(?:update|patch|security|verify|account).{0,80}(?:link|url)", "Pushes the reader toward a link for a security or account action."),
    ("Payment redirection", "High", r"(?:change|updated?|new).{0,45}(?:bank|account|payment) details|pay.{0,35}(?:gift card|crypto|bitcoin)", "Mentions changed payment details or an unusual payment method."),
    ("Suspicious attachment", "Medium", r"(?:open|enable|run).{0,40}(?:macro|attachment|invoice\.(?:iso|img|js|vbs|hta|lnk))", "Encourages opening an attachment or enabling active content."),
]



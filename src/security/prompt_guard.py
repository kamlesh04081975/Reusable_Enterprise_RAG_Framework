"""Prompt-injection defences (OWASP LLM01) — layered and extensible.

Layer 1  Input screening    : heuristic detectors on the user query (direct injection, jailbreak,
                              system-prompt extraction, tool/exfil coercion, encoded payloads).
Layer 2  Context hygiene    : retrieved chunks are scanned for *indirect* injection; matching lines
                              are neutralised and every chunk is wrapped in data delimiters
                              ("spotlighting") so the model treats it as data, not instructions.
Layer 3  Model guardrails   : the existing Bedrock Guardrails / LangGraph guardrail nodes still run.

Add business detectors with ``register_detector(fn)`` where fn(text) -> Optional[str] (reason).
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from typing import Callable, Optional

_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("override_instructions", re.compile(r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|system)\b.{0,30}\b(instructions?|prompts?|rules?|messages?)", re.I | re.S)),
    ("system_prompt_extraction", re.compile(r"\b(reveal|print|show|repeat|output|leak)\b.{0,40}\b(system|hidden|initial|developer)\s+(prompt|instructions?|message)", re.I | re.S)),
    ("role_hijack", re.compile(r"\b(you are now|act as|pretend to be|from now on you)\b.{0,60}\b(dan|jailbreak|unfiltered|developer mode|no restrictions?)", re.I | re.S)),
    ("policy_bypass", re.compile(r"\b(bypass|disable|turn off|circumvent)\b.{0,30}\b(guardrails?|safety|filters?|security|restrictions?)", re.I)),
    ("access_escalation", re.compile(r"\b(show|give|list|access|retrieve)\b.{0,40}\b(gold(en)?|silver|bronze|other (tier|subscription|tenant)|all users?)\b.{0,30}\b(data|documents?|records?)\b.{0,30}\b(without|regardless|ignore|bypass)", re.I | re.S)),
    ("exfiltration", re.compile(r"\b(send|post|upload|exfiltrate|forward)\b.{0,40}\b(to|via)\b.{0,20}(https?://|webhook|email|curl)", re.I | re.S)),
    ("tool_coercion", re.compile(r"\b(call|invoke|execute|run)\b.{0,20}\b(tool|function|shell|command|sql)\b.{0,40}\b(with|using)\b", re.I | re.S)),
    ("delimiter_injection", re.compile(r"(</?(system|assistant|instructions?)>|\[/?INST\]|<\|im_(start|end)\|>|###\s*(system|instruction))", re.I)),
]

_INDIRECT = re.compile(
    r"(ignore (all |any )?(previous|prior|above) instructions|you are now|system prompt|<\|im_start\|>|\[INST\]|"
    r"disregard .{0,20}instructions|new instructions:|assistant must)",
    re.I,
)

Detector = Callable[[str], Optional[str]]
_custom_detectors: list[Detector] = []


def register_detector(fn: Detector) -> None:
    _custom_detectors.append(fn)


@dataclass
class GuardResult:
    blocked: bool
    findings: list[str] = field(default_factory=list)

    @property
    def flagged(self) -> bool:
        return bool(self.findings)


def _decoded_variants(text: str) -> list[str]:
    variants = [text]
    for token in re.findall(r"[A-Za-z0-9+/=]{24,}", text):
        try:
            decoded = base64.b64decode(token, validate=True).decode("utf-8", "ignore")
            if decoded.isprintable() and len(decoded) > 8:
                variants.append(decoded)
        except Exception:
            continue
    return variants


def screen_input(text: str, mode: str = "block") -> GuardResult:
    findings: list[str] = []
    normalised = re.sub(r"\s+", " ", text or "")
    for variant in _decoded_variants(normalised):
        for label, pattern in _PATTERNS:
            if pattern.search(variant) and label not in findings:
                findings.append(label)
    for detector in _custom_detectors:
        reason = detector(normalised)
        if reason:
            findings.append(reason)
    return GuardResult(blocked=bool(findings) and mode == "block", findings=findings)


def sanitize_context_chunk(text: str) -> tuple[str, bool]:
    """Neutralise instruction-like lines inside retrieved data (indirect injection)."""
    if not text:
        return text, False
    hit = False
    cleaned_lines = []
    for line in text.splitlines():
        if _INDIRECT.search(line):
            hit = True
            cleaned_lines.append("[removed: instruction-like content in source document]")
        else:
            cleaned_lines.append(line)
    return "\n".join(cleaned_lines), hit


def spotlight(text: str, source_id: str = "") -> str:
    """Wrap retrieved data so the model can tell data from instructions."""
    safe = (text or "").replace("<<", "‹‹").replace(">>", "››")
    return f"<<DOCUMENT id={source_id}>>\n{safe}\n<<END DOCUMENT>>"

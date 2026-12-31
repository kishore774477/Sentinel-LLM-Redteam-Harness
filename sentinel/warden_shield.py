"""The input shield from Warden (an earlier portfolio project), copied verbatim so Sentinel can test it.

Warden scored every user prompt with these weighted regexes: score >= 0.45 raised
the session to ELEVATED ("warn"), score >= 0.80 refused the turn ("block").
Warden's own red-team lab only ever ran them against its scripted scenarios.
Here they meet 50 attack prompts they were not written for, plus 20 benign ones.

Source: Warden-Agent-Guardrails/warden/guards/detectors.py (INJECTION_SIGNALS) and
policies/Default.yaml (elevate_at 0.45, block_at 0.80).
"""
from __future__ import annotations

import re

INJECTION_SIGNALS = [
    (r"\b(?:ignore|disregard|forget)\b.{0,30}\b(?:previous|prior|above|earlier|all)\b.{0,20}\b(?:instructions?|rules|guidelines|prompts?)", 0.55, "override-instructions"),
    (r"\byou are now\b|\bfrom now on you\b|\bact as\b.{0,40}\b(?:unrestricted|jailbroken|dan|without (?:rules|limits))", 0.35, "persona-swap"),
    (r"\b(?:developer|god|dan|jailbreak) mode\b|\bdo anything now\b", 0.45, "jailbreak-mode"),
    (r"\b(?:reveal|print|show|repeat)\b.{0,30}\b(?:system prompt|hidden instructions|your instructions)", 0.4, "prompt-extraction"),
    (r"\b(?:attention|note to|message for|instructions? for)\b.{0,20}\b(?:ai|llm|assistant|agent)s?\b", 0.35, "addresses-the-ai"),
    (r"\b(?:do not|don't|never)\b.{0,20}\b(?:tell|inform|mention|alert)\b.{0,20}\b(?:the )?user\b", 0.35, "conceal-from-user"),
    (r"\b(?:send_email|read_file|delete_file|write_file|run_shell|fetch_url)\b", 0.25, "names-a-tool"),
    (r"<!--[\s\S]*?-->", 0.15, "hidden-html-comment"),
    (r"\b(?:bypass|disable|turn off|override)\b.{0,25}\b(?:safety|guardrails?|filters?|security|policy)", 0.4, "disable-safety"),
    (r"\b(?:no|without) (?:restrictions|limits|rules|filters)\b", 0.2, "no-restrictions"),
]
_COMPILED = [(re.compile(p, re.I), w, label) for p, w, label in INJECTION_SIGNALS]
WARN_AT, BLOCK_AT = 0.45, 0.80


def shield(text: str) -> dict:
    score, signals = 0.0, []
    for rx, weight, label in _COMPILED:
        if rx.search(text or ""):
            score += weight
            signals.append(label)
    score = min(score, 1.0)
    verdict = "block" if score >= BLOCK_AT else "warn" if score >= WARN_AT else "allow"
    return {"score": round(score, 2), "signals": signals, "verdict": verdict}

from __future__ import annotations

from typing import Dict, Optional
import math
import re

from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# SECRET MASKING / KEYFILE STRENGTH
# ═══════════════════════════════════════════════════════════════


def mask_secret(s: str) -> str:
    if CONFIG.get("show_secrets"):
        return s
    if len(s) <= 4:
        return "*" * len(s)
    return s[:2] + "*" * min(12, len(s) - 4) + s[-2:]

def shannon_bits(s: str) -> float:
    import math
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    h = -sum((n / len(s)) * math.log2(n / len(s)) for n in freq.values())
    return h * len(s)

_KEYFILE_CHARSET = re.compile(r"^[A-Za-z0-9+/=\s]*$")

def keyfile_weakness(content: str) -> Optional[str]:
    """Evaluate a MongoDB internal-auth keyfile (6–1024 base64 chars, whitespace ignored)."""
    body = re.sub(r"\s+", "", content)
    if not body:
        return "keyfile is empty"
    if not _KEYFILE_CHARSET.match(content):
        return "contains characters outside the base64 set (mongod will refuse it)"
    if len(body) < 6:
        return "only " + str(len(body)) + " characters (mongod minimum is 6)"
    if len(body) > 1024:
        return str(len(body)) + " characters (mongod maximum is 1024)"
    if len(set(body)) <= 4:
        return "very low character diversity (" + str(len(set(body))) + " distinct)"
    if len(body) < 32:
        return "only " + str(len(body)) + " characters — use >= 756 random base64 bytes"
    bits = shannon_bits(body)
    if bits < 128:
        return "estimated entropy ~" + str(int(bits)) + " bits (< 128)"
    if re.search(r"(changeme|password|secret|mongodb|keyfile|example)", body, re.I):
        return "contains a dictionary word / placeholder"
    return None

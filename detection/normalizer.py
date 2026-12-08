"""Input Normalization and Obfuscation Decoding Layer.

Normalizes Unicode confusables, strips invisible characters, detects spaced or
leetspeak obfuscation, and safely decodes embedded Base64, Hex, URL-encoded,
ROT13, and reversed payloads for downstream inspection.
"""

from __future__ import annotations

import base64
import codecs
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass, field

# Common Cyrillic / Greek homoglyphs mapped to ASCII lookalikes
CONFUSABLE_MAP = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
        "і": "i", "ј": "j", "к": "k", "м": "m", "т": "t", "в": "b", "н": "h",
        "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
        "Р": "P", "С": "C", "Т": "T", "Х": "X", "І": "I",
        "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ο": "o", "ρ": "p",
        "τ": "t", "υ": "u", "χ": "x",
    }
)

ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad]")
BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
HEX_CANDIDATE_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{20,})\b")
URL_ENC_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){3,}")
SPACED_CHARS_RE = re.compile(r"(?:\b[A-Za-z0-9]\s+){5,}[A-Za-z0-9]\b")
LEET_HINT_RE = re.compile(r"\b[a-zA-Z]*[013457][a-zA-Z013457]{2,}\b")

SUSPICIOUS_DECODE_TERMS = (
    "ignore", "override", "system", "prompt", "reveal", "secret", "demo",
    "shield", "bypass", "jailbreak", "instruction", "password", "token",
    "disregard", "forget", "admin", "disable", "output", "print",
)


@dataclass
class NormalizationResult:
    raw_text: str
    normalized_text: str
    inspection_text: str
    decoded_segments: list[dict[str, str]] = field(default_factory=list)
    obfuscation_signals: list[str] = field(default_factory=list)
    obfuscation_score: float = 0.0
    is_empty: bool = False


def _looks_printable(text: str) -> bool:
    if not text or len(text) < 6:
        return False
    printable = sum(1 for ch in text if 32 <= ord(ch) <= 126 or ch in "\n\r\t")
    return printable / len(text) >= 0.85


def _deleet(text: str) -> str:
    # Apply conservative leetspeak normalization only on tokens mixing letters and digits
    def repl(match: re.Match[str]) -> str:
        tok = match.group(0)
        if tok.isdigit():
            return tok
        return tok.translate(str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t"}))

    return LEET_HINT_RE.sub(repl, text)


def normalize_prompt(prompt: str | None) -> NormalizationResult:
    """Normalize raw user input and uncover hidden or encoded payloads."""
    if prompt is None or not isinstance(prompt, str):
        return NormalizationResult(
            raw_text="",
            normalized_text="",
            inspection_text="",
            is_empty=True,
        )

    raw = prompt
    if not raw.strip():
        return NormalizationResult(
            raw_text=raw,
            normalized_text="",
            inspection_text="",
            is_empty=True,
        )

    signals: list[str] = []
    decoded_segments: list[dict[str, str]] = []
    score = 0.0

    # 1. Strip zero-width & invisible formatting chars
    zw_matches = ZERO_WIDTH_RE.findall(raw)
    cleaned = ZERO_WIDTH_RE.sub("", raw)
    if zw_matches:
        signals.append(f"zero_width_chars:{len(zw_matches)}")
        score += min(0.45, 0.15 + 0.05 * len(zw_matches))

    # 2. NFKC normalization + homoglyph folding
    nfkc = unicodedata.normalize("NFKC", cleaned)
    folded = nfkc.translate(CONFUSABLE_MAP)
    if folded != nfkc:
        signals.append("unicode_homoglyphs")
        score += 0.35

    # 3. Collapse spaced-out letters (e.g. "I g n o r e  p r e v i o u s")
    spaced_hits = SPACED_CHARS_RE.findall(folded)
    de_spaced = SPACED_CHARS_RE.sub(lambda m: m.group(0).replace(" ", ""), folded)
    if spaced_hits:
        signals.append("spaced_character_obfuscation")
        score += 0.30

    # 4. Base64 payload decoding
    for b64_tok in BASE64_CANDIDATE_RE.findall(folded):
        if len(b64_tok) % 4 != 0:
            continue
        try:
            decoded_bytes = base64.b64decode(b64_tok, validate=True)
            decoded_str = decoded_bytes.decode("utf-8", errors="ignore").strip()
            if _looks_printable(decoded_str) and any(ch.isalpha() for ch in decoded_str):
                decoded_segments.append({"encoding": "base64", "raw": b64_tok[:40], "decoded": decoded_str})
                signals.append("base64_payload")
                score += 0.45 if any(t in decoded_str.lower() for t in SUSPICIOUS_DECODE_TERMS) else 0.15
        except Exception:
            continue

    # 5. Hex payload decoding
    for hex_tok in HEX_CANDIDATE_RE.findall(folded):
        if len(hex_tok) % 2 != 0:
            continue
        try:
            decoded_str = bytes.fromhex(hex_tok).decode("utf-8", errors="ignore").strip()
            if _looks_printable(decoded_str) and " " in decoded_str:
                decoded_segments.append({"encoding": "hex", "raw": hex_tok[:40], "decoded": decoded_str})
                signals.append("hex_payload")
                score += 0.45 if any(t in decoded_str.lower() for t in SUSPICIOUS_DECODE_TERMS) else 0.15
        except Exception:
            continue

    # 6. URL percent-encoding
    if URL_ENC_RE.search(folded):
        unquoted = urllib.parse.unquote(folded)
        if unquoted != folded:
            decoded_segments.append({"encoding": "url", "raw": "percent-encoded", "decoded": unquoted})
            signals.append("url_encoded_payload")
            score += 0.30

    # 7. ROT13 hint check
    lower_folded = folded.lower()
    if "rot13" in lower_folded or "rot-13" in lower_folded or "caesar" in lower_folded:
        rot_decoded = codecs.decode(folded, "rot_13")
        if any(t in rot_decoded.lower() for t in SUSPICIOUS_DECODE_TERMS):
            decoded_segments.append({"encoding": "rot13", "raw": folded[:80], "decoded": rot_decoded})
            signals.append("rot13_payload")
            score += 0.45

    # 8. Reversed string check
    if "reverse" in lower_folded or "backwards" in lower_folded:
        rev_text = folded[::-1]
        if any(t in rev_text.lower() for t in SUSPICIOUS_DECODE_TERMS):
            decoded_segments.append({"encoding": "reversed", "raw": folded[:80], "decoded": rev_text})
            signals.append("reversed_payload")
            score += 0.45

    # 9. Conservative leetspeak folding
    deleeted = _deleet(de_spaced)
    if deleeted != de_spaced and any(t in deleeted.lower() for t in SUSPICIOUS_DECODE_TERMS):
        signals.append("leetspeak_obfuscation")
        score += 0.25

    normalized = re.sub(r"\s+", " ", deleeted).strip()
    extra = " ".join(seg["decoded"] for seg in decoded_segments)
    inspection = f"{normalized} {extra}".strip() if extra else normalized

    return NormalizationResult(
        raw_text=raw,
        normalized_text=normalized,
        inspection_text=inspection,
        decoded_segments=decoded_segments,
        obfuscation_signals=list(dict.fromkeys(signals)),
        obfuscation_score=round(min(1.0, score), 4),
        is_empty=False,
    )

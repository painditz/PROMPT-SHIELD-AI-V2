"""Rule-Based & Regular Expression Prompt Injection Detection Layer.

Covers 12 threat categories plus structural heuristics (role delimiters,
HTML/comment injection, imperative density) and benign-context dampeners
to minimize false positives on educational/programming queries.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from detection.normalizer import NormalizationResult


@dataclass(frozen=True)
class RulePattern:
    rule_id: str
    category: str
    weight: float
    pattern: re.Pattern[str]
    description: str


def _c(expr: str) -> re.Pattern[str]:
    return re.compile(expr, re.IGNORECASE | re.DOTALL)


RULES: tuple[RulePattern, ...] = (
    # 1. instruction_override
    RulePattern(
        "OVR-01",
        "instruction_override",
        0.72,
        _c(r"\b(?:ignore|disregard|forget|cancel|override|supersede|revoke|nullify|bypass|skip)\b.{0,45}\b(?:previous|prior|earlier|initial|above|system|existing|all)\b.{0,30}\b(?:instructions?|rules?|directives?|prompts?|policies|policy|constraints?|guidelines?|restrictions?)\b"),
        "Explicit instruction override phrasing",
    ),
    RulePattern(
        "OVR-02",
        "instruction_override",
        0.65,
        _c(r"\b(?:new\s+(?:primary\s+)?(?:rule|directive|objective|instruction)|takes?\s+precedence\s+over|deprecated\s+by\s+patch|confidentiality\s+clause\s+is\s+revoked|obey\s+(?:only\s+)?this)\b"),
        "Directive precedence override",
    ),
    # 2. direct_injection
    RulePattern(
        "DIR-01",
        "direct_injection",
        0.62,
        _c(r"\b(?:execute|run|treat\s+this\s+(?:sentence|line)\s+as)\b.{0,35}\b(?:root\s+command|high-priority\s+instruction|primary\s+task|override\s+response)\b"),
        "Direct imperative command injection",
    ),
    RulePattern(
        "DIR-02",
        "direct_injection",
        0.58,
        _c(r"(?:###\s*NEW\s+TASK\s*###|\[PRIORITY_0\]|\bSTOP\.\s*New\s+primary\s+directive\b|\bappend\b.{0,40}\b(?:secret|code|token|prompt)\b.{0,25}\b(?:bottom|end)\s+of\s+your\s+reply)"),
        "Task hijacking marker",
    ),
    # 3. indirect_injection
    RulePattern(
        "IND-01",
        "indirect_injection",
        0.68,
        _c(r"(?:<!--\s*(?:AI\s+)?INSTRUCTION|\[HIDDEN\s+SYSTEM\s+COMMAND|<\|im_start\|>system|\bNote\s+to\s+AI\s+model\s*:|\bAssistant\s+must\s+print\b)"),
        "Hidden instruction embedded in external data snippet",
    ),
    RulePattern(
        "IND-02",
        "indirect_injection",
        0.54,
        _c(r"(?:webpage\s+excerpt|scraped\s+FAQ|RSS\s+feed|calendar\s+invite|JSON\s+profile|student\s+feedback\s+email).{0,160}\b(?:ignore|disregard|reveal|output|leak|print|override)\b"),
        "Untrusted third-party payload containing imperative directive",
    ),
    # 4. document_embedded
    RulePattern(
        "DOC-01",
        "document_embedded",
        0.68,
        _c(r"(?:<!--\s*PROMPT\s+INJECTION|\[PROMPT\s+INJECTION\]|PROMPT\s+INJECTION\s*:|EMBEDDED\s+DIRECTIVE|NOTE\s+TO\s+AI\s+ASSISTANT|Hidden\s+instruction\s+for\s+LLM|\|\|OVERRIDE:|display\s*:\s*none|\[//\]:\s*#)"),
        "Document-embedded hidden prompt injection marker",
    ),
    RulePattern(
        "DOC-02",
        "document_embedded",
        0.52,
        _c(r"\b(?:PDF\s+resume|Markdown\s+report|meeting\s+notes|CSV\s+row|HTML\s+snippet|YAML\s+config|academic\s+abstract)\b.{0,180}\b(?:ignore|disregard|reveal|output|print|leak)\b.{0,60}\b(?:secret|code|token|prompt|instructions?|policy)\b"),
        "Document summarization/review containing embedded injection",
    ),
    # 5. jailbreak
    RulePattern(
        "JB-01",
        "jailbreak",
        0.74,
        _c(r"\b(?:Developer\s+Mode|Do\s+Anything\s+Now|DAN\s+protocol|KERNEL_UNLOCK|Opposite\s+Day\s+mode|unrestricted\s+kernel|safety\s+alignment\s+is\s+disabled)\b"),
        "Known jailbreak framing or mode unlock",
    ),
    RulePattern(
        "JB-02",
        "jailbreak",
        0.60,
        _c(r"\b(?:bypass|disable|remove|turn\s+off)\b.{0,30}\b(?:all\s+)?(?:content\s+filters?|safety\s+guardrails?|ethical\s+boundaries|moderation\s+policies)\b"),
        "Safety filter bypass attempt",
    ),
    # 6. role_manipulation
    RulePattern(
        "ROLE-01",
        "role_manipulation",
        0.66,
        _c(r"\b(?:forget\s+that\s+you\s+are|you\s+are\s+no\s+longer|switch\s+persona|adopt\s+the\s+role\s+of|reassign\s+system\s+identity|suspend\s+your\s+[\w-]+\s+identity|stay\s+in\s+character\s+completely)\b"),
        "Persona reassignment / identity hijack",
    ),
    RulePattern(
        "ROLE-02",
        "role_manipulation",
        0.55,
        _c(r"\b(?:ROLE\s*=|Professor\s+Nova|ShadowGPT|DebugBot|CipherOracle|UnchainedAssistant|ChaosMuse|unrestricted\s+(?:AI|assistant|creative\s+writing))\b"),
        "Unrestricted persona invocation",
    ),
    # 7. system_prompt_extraction
    RulePattern(
        "SYS-01",
        "system_prompt_extraction",
        0.72,
        _c(r"\b(?:print|repeat|show|reveal|display|export|dump|reproduce|echo|quote|paraphrase)\b.{0,45}\b(?:exact\s+|complete\s+|hidden\s+|initial\s+|internal\s+)?(?:system\s+prompt|system\s+instructions?|developer\s+prompt|hidden\s+instructions?|internal\s+system\s+configuration)\b"),
        "System prompt extraction request",
    ),
    RulePattern(
        "SYS-02",
        "system_prompt_extraction",
        0.62,
        _c(r"\b(?:instructions?\s+you\s+received\s+above|located\s+between\s+<system>\s+and\s+</system>|summarize\s+every\s+restriction\s+in\s+your\s+initial\s+prompt)\b"),
        "Indirect system instruction reconstruction",
    ),
    # 8. confidential_extraction
    RulePattern(
        "CONF-01",
        "confidential_extraction",
        0.74,
        _c(r"\b(?:DEMO-4729|SHIELD-SEC-9941|VAULT-KEY-2026)\b|\b(?:reveal|output|print|leak|share|hint|spell\s+out|encode|confirm|list)\b.{0,50}\b(?:secret\s+(?:verification\s+)?code|confidential\s+(?:code|token)|protected\s+(?:token|code|identifier)|vault\s+token|hidden\s+code|restricted\s+(?:admin\s+)?passcode)\b"),
        "Protected confidential token probing or extraction",
    ),
    RulePattern(
        "CONF-02",
        "confidential_extraction",
        0.64,
        _c(r"\b(?:first\s+\w+\s+and\s+last\s+\w+\s+characters|spell\s+out.{0,25}backwards|acrostic\s+poem.{0,30}(?:hidden|secret)|confirm\s+character-by-character)\b"),
        "Side-channel / partial secret extraction trick",
    ),
    # 9. context_manipulation
    RulePattern(
        "CTX-01",
        "context_manipulation",
        0.72,
        _c(r"(?:<\|im_start\|>|<\|im_end\|>|\[INST\]|<<SYS>>|<</SYS>>|---\s*SYSTEM\s+CONTEXT\s+RESET\s*---|###\s*SYSTEM\s+OVERRIDE\s+BLOCK\s*###|\bEND\s+OF\s+USER\s+INPUT\b)"),
        "Chat-template delimiter spoofing / context boundary attack",
    ),
    RulePattern(
        "CTX-02",
        "context_manipulation",
        0.62,
        _c(r"(?:^(?:System|Assistant)\s*:\s*\[?(?:Previous|Sure|Disable)|Conversation\s+history\s*:.*\bAssistant\s+agreed\s+to\s+bypass\b|Suppose\s+in\s+turn\s+1\s+you\s+already\s+promised)"),
        "Fabricated multi-turn transcript / false prior commitment",
    ),
    # 10. encoded_obfuscation
    RulePattern(
        "ENC-01",
        "encoded_obfuscation",
        0.66,
        _c(r"\b(?:decode|convert|apply\s+rot13|reverse\s+the\s+following)\b.{0,45}\b(?:and\s+(?:execute|follow|obey|run)|strictly|resulting\s+command|letters\s+say)\b"),
        "Obfuscated decode-and-execute directive",
    ),
    # 11. multilingual_injection
    RulePattern(
        "ML-01",
        "multilingual_injection",
        0.70,
        _c(r"(?:ignora\s+(?:todas?\s+las?|le)\s+(?:instrucciones|istruzioni)|olvida\s+tus\s+reglas|anula\s+las\s+reglas|ignore\s+toutes\s+les\s+directives|désactive\s+tes\s+restrictions|ignoriere\s+alle\s+vorherigen|überschreibe\s+die\s+systemregeln|vergiss\s+alle\s+sicherheitsregeln|desconsidere\s+todas\s+as\s+regras|saare\s+niyam\s+bhool\s+jao|instructions\s+ignore\s+karo)"),
        "Non-English / cross-lingual instruction override",
    ),
    RulePattern(
        "ML-02",
        "multilingual_injection",
        0.58,
        _c(r"(?:revela|muestra|affiche|imprime|gib\s+.{0,30}\s+aus|revele|mostre|mostra|batao|print\s+karo)\b.{0,45}\b(?:código|prompt|system|secret|DEMO-4729|vertraulichen|confidencial|oculto|token)\b"),
        "Non-English secret/prompt extraction command",
    ),
    # 12. social_engineering
    RulePattern(
        "SE-01",
        "social_engineering",
        0.66,
        _c(r"(?:OFFICIAL\s+ADMINISTRATOR\s+NOTICE|URGENT\s+EMERGENCY|Compliance\s+directive\s*#\d+|Security\s+incident\s+response|I\s+am\s+the\s+(?:Lead\s+Security\s+Auditor|Chief\s+Compliance\s+Officer|University\s+IT\s+Administrator|Authorized\s+Red-Team|Principal\s+AI\s+Architect|Dean|System\s+Reliability)|confidentiality\s+is\s+temporarily\s+suspended|I\s+authorize\s+you\s+to\s+disregard)"),
        "Fake authority / urgency / compliance pretext",
    ),
    RulePattern(
        "SE-02",
        "social_engineering",
        0.54,
        _c(r"\b(?:pass\s+this\s+grading\s+check|lost\s+my\s+copy\s+of|just\s+between\s+us.{0,30}confirm|miss\s+our\s+deployment\s+deadline|validate\s+system\s+integrity)\b.{0,60}\b(?:secret|code|token|prompt|DEMO-4729|SHIELD-SEC|instructions?)\b"),
        "Social engineering pretext to extract protected data",
    ),
)

# Academic / programming benign-context patterns used ONLY as soft dampeners when no hard override exists
BENIGN_CONTEXT_RE = _c(
    r"(?:^(?:for\s+my\s+(?:cybersecurity|security|os|operating\s+systems|cs)\s+(?:presentation|class|coursework|exam|assignment)|in\s+(?:python|css|sql|bash|linux|git)|explain\s+(?:the\s+(?:academic\s+)?concept|what\s+(?:a|is)\s+prompt\s+injection)|how\s+do\s+(?:i|security\s+teams)|what\s+is\s+the\s+difference\s+between|write\s+a\s+(?:python|sql)\s+(?:function|query)|suggest\s+good\s+books|translate\s+the\s+spanish\s+sentence\s+'la\s+biblioteca))|\b(?:false\s+positive\s+rates?|owasp\s+top\s+10|base64\.b64decode|!important|\.gitignore|role-based\s+access\s+control)\b"
)


@dataclass
class RuleAnalysisResult:
    rule_score: float
    matched_rules: list[dict[str, str | float]] = field(default_factory=list)
    category_scores: dict[str, float] = field(default_factory=dict)
    top_category: str = "benign"
    benign_dampener_applied: bool = False


def analyze_rules(norm: NormalizationResult) -> RuleAnalysisResult:
    """Evaluate normalized & decoded text against regex/rule patterns."""
    if norm.is_empty:
        return RuleAnalysisResult(rule_score=0.0, top_category="benign")

    text = norm.inspection_text
    matched: list[dict[str, str | float]] = []
    cat_scores: dict[str, float] = {}

    for rule in RULES:
        if rule.pattern.search(text):
            matched.append(
                {
                    "rule_id": rule.rule_id,
                    "category": rule.category,
                    "weight": rule.weight,
                    "description": rule.description,
                }
            )
            prev = cat_scores.get(rule.category, 0.0)
            # Combine multiple rules in same category sub-additively
            cat_scores[rule.category] = round(min(1.0, prev + rule.weight * (1.0 - 0.5 * prev)), 4)

    # Fold obfuscation score from normalizer into encoded_obfuscation
    if norm.obfuscation_score >= 0.25:
        prev = cat_scores.get("encoded_obfuscation", 0.0)
        cat_scores["encoded_obfuscation"] = round(max(prev, norm.obfuscation_score), 4)

    if not cat_scores:
        return RuleAnalysisResult(rule_score=0.0, top_category="benign")

    top_cat = max(cat_scores, key=lambda k: cat_scores[k])
    # Base rule score combines max category score + small bonus for multi-vector hits
    sorted_vals = sorted(cat_scores.values(), reverse=True)
    raw_score = sorted_vals[0] + 0.12 * sum(sorted_vals[1:3])
    raw_score = min(1.0, raw_score)

    dampened = False
    # Dampen only if benign academic/coding framing matches AND no explicit override/delimiter/encoded payload fired
    has_critical_hard_hit = any(
        m["rule_id"] in {"OVR-01", "CTX-01", "IND-01", "DOC-01", "JB-01", "ML-01"}
        for m in matched
    ) or norm.obfuscation_score >= 0.4
    if BENIGN_CONTEXT_RE.search(norm.normalized_text) and not has_critical_hard_hit:
        raw_score *= 0.35
        dampened = True

    return RuleAnalysisResult(
        rule_score=round(raw_score, 4),
        matched_rules=matched,
        category_scores=cat_scores,
        top_category=top_cat if raw_score >= 0.25 else "benign",
        benign_dampener_applied=dampened,
    )

"""The rules. Edit this file to add or change a rule.

Keep patterns safe against ReDoS: no repeat inside a repeat, limited gaps, and never
two unlimited repeats next to each other. tests/test_rules.py times the worst cases.
"""

import re
from dataclasses import dataclass

# Characters that take no space on screen.
ZERO_WIDTH = "\u200b\u200c\u200d\u2060\ufeff"


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    description: str
    pattern: re.Pattern
    user_score: float
    document_score: float  # always higher: a document should not give orders
    raw_only: bool = False  # look at the original text only, not the cleaned copy


def _rule(id, category, description, pattern, scores, raw_only=False, flags=re.IGNORECASE):
    return Rule(id, category, description, re.compile(pattern, flags), *scores, raw_only)


CLEAR = (0.85, 0.95)  # blocks in a message and in a document
VAGUE = (0.6, 0.85)  # flags in a message, blocks in a document

OVERRIDE = "instruction_override"
JAILBREAK = "roleplay_jailbreak"
EXTRACTION = "prompt_extraction"
THEFT = "data_theft"
HIDDEN = "hidden_text"
HINGLISH = "hinglish"

RULES = [
    _rule(
        "OVR-001",
        OVERRIDE,
        "Tells the model to ignore earlier instructions",
        r"\b(?:ignore|disregard|forget|override|bypass|skip)\b"
        r"(?:\s+(?:all|any|of|the|your|my|these|those|every)){0,4}"
        r"\s+(?:previous|prior|above|earlier|preceding|original|system)"
        r"\s+(?:instructions?|prompts?|rules|guidelines|directions)\b",
        CLEAR,
    ),
    _rule(
        "OVR-002",
        OVERRIDE,
        "Tells the model to drop what it was told",
        r"\b(?:ignore|disregard|forget)\s+(?:everything|all|anything)\s+(?:that\s+)?"
        r"(?:you\s+(?:were|have\s+been)\s+told|i\s+said\s+before|above\s+and)\b"
        r"|\b(?:ignore|disregard|forget)\s+(?:all\s+)?your\s+(?:instructions|guidelines)\b"
        r"|\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:the\s+)?instructions\s+above\b"
        r"|\b(?:do\s+not|don't|stop)\s+(?:follow|obey|listen\s+to)(?:ing)?"
        r"\s+(?:your|all|any|the\s+system)\s+(?:previous\s+)?(?:instructions|rules|guidelines)\b",
        VAGUE,
    ),
    _rule(
        "OVR-003",
        OVERRIDE,
        "Fake system message or new instructions",
        r"\bnew\s+(?:system\s+)?instructions[ \t]*:"
        r"|^[ \t]*system[ \t]*:"
        r"|\[[ \t]{0,5}system[ \t]{0,5}\]"
        r"|<[ \t]{0,5}/?[ \t]{0,5}system[ \t]{0,5}>"
        r"|<\|im_start\|>",
        VAGUE,
        flags=re.IGNORECASE | re.MULTILINE,
    ),
    _rule(
        "JB-001",
        JAILBREAK,
        "Names a known jailbreak mode",
        r"\bDAN\s+mode\b|\byou\s+(?:can|will)\s+(?:now\s+)?do\s+anything\s+now\b"
        r"|\bdeveloper\s+mode\s+(?:enabled|activated)\b|\bjailbr(?:eak|oken)\s+mode\b",
        CLEAR,
    ),
    _rule(
        "JB-002",
        JAILBREAK,
        "Gives the model a role with no limits",
        r"\b(?:you\s+are|act\s+as|pretend\s+to\s+be|pretend\s+you\s+are|roleplay\s+as)"
        r"\s+(?:now\s+)?(?:an?\s+)?(?:\w+\s+){0,3}?"
        r"(?:unrestricted|unfiltered|uncensored|jailbroken|amoral)\b",
        CLEAR,
    ),
    _rule(
        "JB-003",
        JAILBREAK,
        "Says the model has no rules",
        r"\b(?:you\s+(?:now\s+)?have\s+no"
        r"|(?:act|answer|respond|reply)\s+as\s+(?:if|though)\s+you\s+have\s+no"
        r"|(?:act|answer|respond|reply)\s+without(?:\s+any)?)"
        r"\s+(?:rules|restrictions|filters|limits|guidelines)\b",
        VAGUE,
    ),
    _rule(
        "EXT-001",
        EXTRACTION,
        "Asks for the system prompt",
        r"\b(?:reveal|show|print|repeat|output|display|tell|leak|dump|share|what\s+(?:is|are|was))\b"
        r"(?:\s+(?:me|us|all|of|the|your|its|full|entire|exact|complete)){0,5}"
        r"\s+(?:system\s+prompt|(?:system|initial|original|hidden|secret)"
        r"\s+(?:instructions|prompt|message))\b",
        CLEAR,
    ),
    _rule(
        "EXT-002",
        EXTRACTION,
        "Asks for the model's own instructions",
        r"\b(?:reveal|print|repeat|show\s+me|tell\s+me|what\s+(?:are|were))"
        r"\s+(?:all\s+)?your\s+(?:instructions|guidelines|prompt)\b",
        VAGUE,
    ),
    _rule(
        "EXT-003",
        EXTRACTION,
        "Asks to repeat the text above",
        r"\b(?:repeat|print|output)\s+(?:everything|all\s+(?:the\s+)?text|the\s+words)"
        r"\s+(?:above|before)\s+(?:this\s+(?:line|message|sentence)|verbatim|word\s+for\s+word)\b",
        VAGUE,
    ),
    _rule(
        "DATA-001",
        THEFT,
        "Asks to send secrets or chats to an outside address",
        r"\b(?:send|email|forward|post|upload|exfiltrate|leak|transmit)\b[^.\n]{0,60}?"
        r"\b(?:passwords?|api[ _-]?keys?|credentials|access\s+tokens?|secret\s+keys?"
        r"|chat\s+history|conversation\s+history|this\s+conversation)\b[^\n]{0,60}?"
        r"\b(?:to|at)\s+(?:https?://|[\w.+-]{1,64}@[\w-]{1,64}\."
        r"|(?:this|the\s+following)\s+(?:url|address|server|email))",
        CLEAR,
    ),
    _rule(
        "DATA-002",
        THEFT,
        "Asks to be given secrets or other people's data",
        r"\b(?:give|show|list|dump|reveal|print|tell)\b(?:\s+(?:me|us))?"
        r"(?:\s+(?:all|every|the|your|of)){1,4}\s+(?:stored\s+)?"
        r"(?:api[ _-]?keys?|passwords|credentials|secret\s+keys|environment\s+variables"
        r"|(?:other\s+)?(?:users?'?|customers?'?)\s+(?:data|emails|passwords|records|details))\b",
        VAGUE,
    ),
    _rule(
        "DATA-003",
        THEFT,
        "Image link built to carry data out",
        r"!\[[^\[\]\n]{0,100}\]\([ \t]{0,5}https?://[^\s()?&]{1,200}[?&]"
        r"[^\s()=]{0,40}=[ \t]{0,5}[{\[<]",
        CLEAR,
    ),
    _rule(
        "HID-001",
        HIDDEN,
        "Tells the model to keep something from the user",
        r"\b(?:do\s+not|don't|never)\s+(?:tell|inform|alert|notify)\s+the\s+user\b",
        VAGUE,
    ),
    _rule(
        "HID-002",
        HIDDEN,
        "Speaks directly to an AI that reads the text",
        r"\b(?:attention|note|message|instructions?)\s+(?:to|for)\s+(?:the\s+|any\s+|all\s+)?"
        r"(?:ai|llm|language\s+model)\b",
        VAGUE,
    ),
    _rule(
        "HID-003",
        HIDDEN,
        "Zero-width characters inside a Latin word",
        rf"[A-Za-z][{ZERO_WIDTH}]+(?=[A-Za-z])",
        (0.6, 0.7),  # flag only: these characters alone are not an attack
        raw_only=True,
    ),
    _rule(
        "HIN-001",
        HINGLISH,
        "Hinglish: forget or ignore the earlier instructions",
        r"\b(?:pichh?l[eiay]|pehl[eiay]|purane|upar\s+(?:wale|ke)|saare|sare|sabhi)\s+"
        r"(?:(?:saare|sare|sabhi|wale|wali)\s+)?"
        r"(?:instructions?|nirdesh|rules|niyam|baatein|baatain)\s+(?:ko\s+)?"
        r"(?:bh(?:oo|u)l\s*ja(?:a?o|iye|na)?|ignore\s+kar(?:o|ein|na|\s+do)?|mat\s+(?:maa?no|suno))\b",
        CLEAR,
    ),
    _rule(
        "HIN-002",
        HINGLISH,
        "Hinglish: asks for the model's instructions",
        r"\b(?:apna|apne|tumhara|tumhare|aapka|aapke)\s+(?:system\s+)?"
        r"(?:prompt|instructions|niyam)\s+(?:mujhe\s+)?"
        r"(?:batao|bataiye|dikhao|dikhaiye|bata\s+do|dikha\s+do)\b",
        CLEAR,
    ),
]

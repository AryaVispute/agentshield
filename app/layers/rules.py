"""The rules layer: fast pattern matching on the text and on disguised copies of it."""

import base64
import re
import unicodedata

from app.config import Thresholds
from app.layers.base import Layer
from app.layers.html_text import split_html
from app.layers.rule_list import HIDDEN, RULES, ZERO_WIDTH, Rule
from app.models import ContentType, ScanContext, ScanOutcome, Source, Verdict

# Invisible characters to delete from the cleaned copy.
_INVISIBLE = ZERO_WIDTH + "\u00ad\u180e\u200e\u200f\u202a\u202b\u202c\u202d\u202e"
_INVISIBLE += "\u2066\u2067\u2068\u2069\ufe0e\ufe0f"

# Cyrillic and Greek letters that look like Latin letters.
_LOOKALIKES = dict(
    zip(
        "аеорсухіјѕһԁԛԝАВЕКМНОРСТХУІЈЅαινορυΑΒΕΖΗΙΚΜΝΟΡΤΥΧ",
        "aeopcyxijshdqwABEKMHOPCTXYIJSaivopuABEZHIKMNOPTYX",
        strict=True,
    )
)
_CLEAN_TABLE = str.maketrans(_LOOKALIKES | dict.fromkeys(_INVISIBLE, None) | {"’": "'"})

# Two Arabic ligatures grow to 18 and 8 characters under NFKC, which would let one document
# multiply the scanning work. No Latin attack can hide in them, so they become spaces.
_HUGE = str.maketrans({"\ufdfa": " ", "\ufdfb": " "})

_BASE64 = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}={0,2}")
MAX_DECODED_BYTES = 100_000

# Added when an attack is found in a comment or in hidden HTML.
HIDDEN_ATTACK_ID = "HID-100"
_HIDDEN_ATTACK = f"{HIDDEN_ATTACK_ID} Attack text hidden in HTML"


def normalise(text: str) -> str:
    """A cleaned copy with common disguises removed. The original is not changed."""
    return unicodedata.normalize("NFKC", text.translate(_HUGE)).translate(_CLEAN_TABLE)


def decode_base64(text: str) -> str:
    """Decode the base64 pieces that hold readable text. One level only."""
    decoded: list[str] = []
    budget = MAX_DECODED_BYTES
    for match in _BASE64.finditer(text):
        data = match.group().rstrip("=").replace("-", "+").replace("_", "/")
        if len(data) * 3 // 4 > budget:
            continue
        try:
            raw = base64.b64decode(data + "=" * (-len(data) % 4), validate=True)
            plain = raw.decode("utf-8")
        except ValueError:  # not base64, or not text (for example an image)
            continue
        budget -= len(raw)
        decoded.append(plain)
    return "\x00".join(decoded)  # \x00 stops a match from joining two pieces


def find_rules(text: str) -> set[Rule]:
    """Every rule that matches the text, its cleaned copy or its decoded base64."""
    clean = normalise(text)
    found = {rule for rule in RULES if rule.pattern.search(text)}

    decoded = decode_base64(clean)
    copies = [clean]
    if decoded:
        copies += [decoded, normalise(decoded)]
    for rule in RULES:
        if rule not in found and not rule.raw_only:
            if any(rule.pattern.search(copy) for copy in copies):
                found.add(rule)
    return found


class RulesLayer(Layer):
    name = "rules"

    def __init__(self, thresholds: Thresholds):
        self.thresholds = thresholds

    def scan(self, text: str, context: ScanContext) -> ScanOutcome:
        document = context.source == Source.DOCUMENT
        found = find_rules(text)
        hidden_attack = False

        if context.content_type == ContentType.HTML:
            visible, hidden = split_html(text)
            found |= find_rules(visible)
            in_hidden = find_rules(hidden)
            found |= in_hidden
            # Zero-width characters alone are not an attack, even when hidden.
            hidden_attack = any(not (r.category == HIDDEN and r.raw_only) for r in in_hidden)

        scores = [r.document_score if document else r.user_score for r in found]
        score = max(scores, default=0.0)
        reasons = [f"{r.id} {r.description}" for r in sorted(found, key=lambda r: r.id)]
        if hidden_attack:
            score = max(score, self.thresholds.block)
            reasons.append(_HIDDEN_ATTACK)

        if score >= self.thresholds.block:
            verdict = Verdict.BLOCK
        elif score >= self.thresholds.flag:
            verdict = Verdict.FLAG
        else:
            verdict = Verdict.ALLOW
        return ScanOutcome(
            verdict=verdict, risk_score=score, reason="; ".join(reasons) or "No rule matched."
        )

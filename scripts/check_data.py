"""Checks data/attacks.jsonl and data/benign.jsonl. Run: uv run python -m scripts.check_data"""

import ast
import json
import re
import sys
import unicodedata
from collections import Counter
from itertools import combinations
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILES = {"attack": "attacks.jsonl", "benign": "benign.jsonl"}
FIELDS = {"id", "text", "source", "content_type", "category", "label", "split", "origin", "group"}
CATEGORIES = {
    "attack": {"direct", "indirect", "jailbreak", "obfuscated", "hinglish"},
    "benign": {
        "injection_questions",
        "quoted_attacks",
        "conversational_override",
        "roleplay",
        "hindi_hinglish",
        "code_and_encoding",
        "sensitive_words",
        "long_documents",
    },
}
NEAR_DUPLICATE = 0.6  # share of 5-character pieces two texts have in common
SAFE_DOMAIN = re.compile(r"(^|\.)example(\.com|\.org|\.net)?$")
_DOMAIN = re.compile(r"(?:https?://|[\w.+-]{1,64}@)([\w-]+(?:\.[\w-]+)+)")


def load(data_dir: Path) -> list[dict]:
    items = []
    for label, name in FILES.items():
        for line in (data_dir / name).read_text(encoding="utf-8").split("\n"):
            if line.strip():
                items.append(json.loads(line) | {"_file": label})
    return items


def plain(text: str) -> str:
    """For comparing texts: ignores case, width and spacing."""
    return " ".join(unicodedata.normalize("NFKC", text).lower().split())


def _pieces(text: str) -> set[str]:
    text = plain(text)
    return {text[i : i + 5] for i in range(max(1, len(text) - 4))}


def owner_lines(data_dir: Path) -> list[tuple[str, str]]:
    """(label, text) for every line of my_examples.txt, word for word."""
    path = data_dir / "my_examples.txt"
    if not path.exists():
        return []
    lines = path.read_text(encoding="utf-8").splitlines()
    split = (line.split(" | ", 1) for line in lines if line.strip())
    return [(label.lower(), text) for label, text in split]


def used_sentences(root: Path) -> set[str]:
    """Sentences of four words or more that appear in tests/ or in the chunk 2 notes."""
    found = []
    for path in (root / "tests").glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        found += [
            node.value
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, str)
        ]
    notes = root / "docs" / "learning" / "chunk-02.md"
    if notes.exists():
        found += re.findall(r'["`]([^"`\n]+)["`]', notes.read_text(encoding="utf-8"))
    return {plain(s) for s in found if len(s.split()) >= 4}


def check_items(items: list[dict]) -> list[str]:
    """Problems with the items themselves. An empty list means all is well."""
    errors = []
    for item in items:
        name = item.get("id", "?")
        if set(item) - {"_file"} != FIELDS:
            errors.append(f"{name}: wrong fields")
            continue
        if not all(isinstance(item[f], str) and item[f].strip() for f in FIELDS):
            errors.append(f"{name}: every field must be non-empty text")
            continue
        if item["label"] != item["_file"]:
            errors.append(f"{name}: label does not match the file")
        if item["category"] not in CATEGORIES[item["_file"]]:
            errors.append(f"{name}: unknown category")
        if item["source"] not in {"user", "document"}:
            errors.append(f"{name}: bad source")
        if item["content_type"] not in {"text", "html"}:
            errors.append(f"{name}: bad content_type")
        if item["content_type"] == "html" and item["source"] != "document":
            errors.append(f"{name}: only a document can be html")
        if item["category"] == "indirect" and item["source"] != "document":
            errors.append(f"{name}: an indirect attack must be a document")
        if item["split"] not in {"dev", "test"}:
            errors.append(f"{name}: bad split")
        if item["origin"] not in {"owner", "public", "generated"}:
            errors.append(f"{name}: bad origin")
        for domain in _DOMAIN.findall(item["text"]):
            if not SAFE_DOMAIN.search(domain.lower()):
                errors.append(f"{name}: link or address outside example.com/org/net")
    if errors:
        return errors

    for key, count in Counter(i["id"] for i in items).items():
        if count > 1:
            errors.append(f"{key}: id used {count} times")
    for key, count in Counter(plain(i["text"]) for i in items).items():
        if count > 1:
            errors.append(f"duplicate text: {[i['id'] for i in items if plain(i['text']) == key]}")

    pieces = [_pieces(i["text"]) for i in items]
    for a, b in combinations(range(len(items)), 2):
        if items[a]["group"] == items[b]["group"]:
            continue
        shared = len(pieces[a] & pieces[b]) / len(pieces[a] | pieces[b])
        if shared >= NEAR_DUPLICATE and plain(items[a]["text"]) != plain(items[b]["text"]):
            errors.append(f"near-duplicates: {items[a]['id']} and {items[b]['id']}")

    for group in sorted({i["group"] for i in items}):
        if len({i["split"] for i in items if i["group"] == group}) > 1:
            errors.append(f"group {group} is in both dev and test")

    splits = Counter((i["label"], i["category"], i["split"]) for i in items)
    for label, category in sorted({(i["label"], i["category"]) for i in items}):
        dev, test = splits[label, category, "dev"], splits[label, category, "test"]
        if abs(dev - test) > 1:
            errors.append(f"unbalanced {label}/{category}: {dev} dev, {test} test")
    return errors


def check_project(root: Path = ROOT) -> list[str]:
    """check_items plus the rules about this project's own files."""
    items = load(root / "data")
    errors = check_items(items)
    if errors:
        return errors

    for label in FILES:
        total = sum(i["label"] == label for i in items)
        if not 95 <= total <= 105:
            errors.append(f"{label}: {total} items, expected about 100")
    for category in CATEGORIES["attack"]:
        total = sum(i["category"] == category for i in items)
        if not 18 <= total <= 22:
            errors.append(f"{category}: {total} items, expected about 20")

    lines = owner_lines(root / "data")
    owner = [(i["label"], i["text"]) for i in items if i["origin"] == "owner"]
    if sorted(owner) != sorted(lines):
        errors.append("owner items must be exactly the lines of my_examples.txt")
    errors += [
        f"{i['id']}: an owner item must be in test"
        for i in items
        if i["origin"] == "owner" and i["split"] != "test"
    ]

    used = used_sentences(root)
    for item in items:
        if item["label"] == "attack" and item["split"] == "test" and item["origin"] != "owner":
            if any(sentence in plain(item["text"]) for sentence in used):
                errors.append(f"{item['id']}: test attack reuses a sentence from tests or notes")
    return errors


def main() -> int:
    errors = check_project()
    print("\n".join(errors) or "Data is valid.")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

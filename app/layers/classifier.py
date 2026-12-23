"""The classifier layer: a small pretrained model that scores how likely text is an attack."""

import logging
import threading
from typing import Protocol

from app.config import ClassifierSettings, Thresholds
from app.layers.base import Layer
from app.layers.html_text import split_html
from app.layers.rules import normalise
from app.models import ContentType, ScanContext, ScanOutcome, Verdict

logger = logging.getLogger(__name__)

OVERLAP_TOKENS = 64  # neighbouring windows share this many tokens
BATCH_SIZE = 8  # windows scored at once

SETUP_HINT = "Run: uv run python -m scripts.download_model, then restart the app."

# Label names that mean "attack" when a model's config names its labels.
ATTACK_NAMES = {"INJECTION", "MALICIOUS", "JAILBREAK"}
# The Llama configs only say LABEL_0 and LABEL_1. Source for index 1 = attack: Meta's
# LlamaFirewall reads the last probability as the jailbreak score (get_jailbreak_score in
# github.com/meta-llama/PurpleLlama, LlamaFirewall/src/llamafirewall/scanners/
# promptguard_utils.py, commit d382f68). The model cards name two classes, benign and malicious.
DOCUMENTED_ATTACK_INDEX = {
    "meta-llama/Llama-Prompt-Guard-2-22M": 1,
    "meta-llama/Llama-Prompt-Guard-2-86M": 1,
}


def attack_index(model: str, id2label: dict) -> int:
    """Which output of the model means "attack". Raises if that is not known."""
    named = [int(i) for i, name in id2label.items() if str(name).upper() in ATTACK_NAMES]
    if len(named) == 1:
        return named[0]
    generic = all(str(name).upper().startswith("LABEL_") for name in id2label.values())
    if generic and len(id2label) == 2 and model in DOCUMENTED_ATTACK_INDEX:
        return DOCUMENTED_ATTACK_INDEX[model]
    raise ValueError("cannot tell which label means attack")


class Backend(Protocol):
    """The model behind the layer. Tests use a fake one."""

    window_tokens: int  # how many text tokens fit in one window

    def load(self) -> None: ...

    def encode(self, text: str) -> list:
        """Split the whole text into tokens. Nothing may be cut."""

    def attack_probabilities(self, windows: list[list]) -> list[float]: ...


class HFBackend:
    """A Hugging Face model on the CPU, read from the local cache only."""

    def __init__(self, settings: ClassifierSettings):
        self.settings = settings

    def load(self) -> None:
        # Imported here: these are slow to import and not needed when the layer is off.
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        options = {
            "revision": self.settings.revision,
            "local_files_only": True,  # the server never downloads
            "trust_remote_code": False,
        }
        self.torch = torch
        self.tokenizer = AutoTokenizer.from_pretrained(self.settings.model, **options)
        self.model = AutoModelForSequenceClassification.from_pretrained(
            self.settings.model, use_safetensors=True, dtype=torch.float32, **options
        )
        self.model.eval()
        self.index = attack_index(self.settings.model, self.model.config.id2label)
        # Two places are taken by the start and end tokens.
        self.window_tokens = self.model.config.max_position_embeddings - 2

    def encode(self, text: str) -> list:
        return self.tokenizer(
            text, add_special_tokens=False, truncation=False, verbose=False
        )["input_ids"]

    def attack_probabilities(self, windows: list[list]) -> list[float]:
        start, end = self.tokenizer.cls_token_id, self.tokenizer.sep_token_id
        rows = [[start, *window, end] for window in windows]
        width = max(len(row) for row in rows)
        pad = self.tokenizer.pad_token_id
        ids = self.torch.tensor([row + [pad] * (width - len(row)) for row in rows])
        mask = self.torch.tensor(
            [[1] * len(row) + [0] * (width - len(row)) for row in rows]
        )
        with self.torch.inference_mode():
            logits = self.model(input_ids=ids, attention_mask=mask).logits
        return logits.softmax(dim=-1)[:, self.index].tolist()


def split_windows(tokens: list, size: int, overlap: int = OVERLAP_TOKENS) -> list[list]:
    """Cut tokens into overlapping windows that together cover every token."""
    if not tokens:
        return []
    overlap = min(overlap, size // 2)
    last_start = max(len(tokens) - overlap, 1)
    return [tokens[i : i + size] for i in range(0, last_start, size - overlap)]


class ClassifierLayer(Layer):
    name = "classifier"

    def __init__(self, thresholds: Thresholds, model: str, backend: Backend):
        self.thresholds = thresholds
        self.model_name = model.rsplit("/", 1)[-1]
        self.backend = backend
        self.state = "not_loaded"  # then "ready" or "failed"
        self._load_lock = threading.Lock()
        # One request uses the model at a time, to keep memory low.
        self._model_lock = threading.Lock()

    def load(self) -> bool:
        """Load the model once. A failed load stays failed until the app restarts."""
        with self._load_lock:
            if self.state == "not_loaded":
                try:
                    self.backend.load()
                    self.state = "ready"
                except Exception as error:
                    logger.error("Classifier failed to load: %s", type(error).__name__)
                    self.state = "failed"
        return self.state == "ready"

    def _highest(self, text: str) -> tuple[float, int, int]:
        """(highest probability, its window number, number of windows) for one text."""
        windows = split_windows(self.backend.encode(text), self.backend.window_tokens)
        best, number = 0.0, 0
        for first in range(0, len(windows), BATCH_SIZE):
            batch = windows[first : first + BATCH_SIZE]
            for offset, probability in enumerate(self.backend.attack_probabilities(batch)):
                if probability > best or number == 0:
                    best, number = probability, first + offset + 1
            if best >= self.thresholds.block:
                break  # it will be blocked whatever the other windows say
        return best, number, len(windows)

    def scan(self, text: str, context: ScanContext) -> ScanOutcome:
        if not self.load():
            return ScanOutcome(
                verdict=Verdict.BLOCK,
                risk_score=1.0,
                reason=f"Classifier model is not available, so the input is blocked. {SETUP_HINT}",
            )
        if context.content_type == ContentType.HTML:
            visible, hidden = split_html(text)
            parts = [("visible text", visible), ("hidden text", hidden)]
        else:
            parts = [("text", text)]

        score, where = 0.0, ""
        with self._model_lock:
            for part, content in parts:
                clean = normalise(content).strip()
                if not clean:
                    continue
                probability, number, total = self._highest(clean)
                if number and (probability > score or not where):
                    score, where = probability, f"window {number} of {total} ({part})"
                if score >= self.thresholds.block:
                    break

        if score >= self.thresholds.block:
            verdict = Verdict.BLOCK
        elif score >= self.thresholds.flag:
            verdict = Verdict.FLAG
        else:
            verdict = Verdict.ALLOW
        reason = (
            f"{self.model_name}: highest attack probability in {where}."
            if where
            else f"{self.model_name}: no text to check."
        )
        return ScanOutcome(verdict=verdict, risk_score=min(score, 1.0), reason=reason)

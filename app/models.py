"""Shapes of the data that goes in and out."""

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Verdict(StrEnum):
    ALLOW = "allow"
    FLAG = "flag"
    BLOCK = "block"


class Source(StrEnum):
    USER = "user"
    DOCUMENT = "document"  # always untrusted


class ContentType(StrEnum):
    TEXT = "text"
    HTML = "html"


class ScanContext(BaseModel):
    """Where a piece of text came from."""

    model_config = ConfigDict(frozen=True)

    source: Source
    content_type: ContentType


class ScanOutcome(BaseModel):
    """What a layer decides."""

    verdict: Verdict
    risk_score: float = Field(ge=0, le=1)
    reason: str


class LayerResult(ScanOutcome):
    """The shared result format of every layer."""

    latency_ms: float = Field(ge=0)


def _not_blank(value: str) -> str:
    # Check only. The text is not changed, because later layers must see hidden characters.
    if not value.strip():
        raise ValueError("must not be empty")
    return value


class Document(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: ContentType
    content: str

    _check_content = field_validator("content")(_not_blank)


class ChatRequest(BaseModel):
    # forbid: a typo like "documets" must not silently skip a document.
    model_config = ConfigDict(extra="forbid")

    message: str
    documents: list[Document] = Field(default_factory=list)

    _check_message = field_validator("message")(_not_blank)


class InputResult(LayerResult):
    """One layer's result for one input."""

    input: str  # "message" or "documents[0]"
    source: Source
    layer: str


class ChatResponse(BaseModel):
    # verdict and risk_score are null when nothing was scanned.
    verdict: Verdict | None
    risk_score: float | None
    detection_active: bool
    detail: str
    documents_received: int
    results: list[InputResult]


class HealthResponse(BaseModel):
    status: str
    version: str
    classifier: str  # off, not_loaded, ready or failed

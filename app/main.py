"""The FastAPI application."""

from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app import __version__
from app.config import Limits, load_policy
from app.layers.base import Layer
from app.layers.build import build_layers
from app.layers.classifier import Backend, ClassifierLayer
from app.models import (
    ChatRequest,
    ChatResponse,
    ContentType,
    HealthResponse,
    InputResult,
    ScanContext,
    Source,
    Verdict,
)

# Field names that are safe to repeat in an error. Any other name came from the caller.
KNOWN_FIELDS = {"body", "message", "documents", "type", "content"}
STRICTNESS = [Verdict.ALLOW, Verdict.FLAG, Verdict.BLOCK]


async def safe_validation_error(request: Request, error: RequestValidationError) -> JSONResponse:
    """HTTP 422 without the input. FastAPI's default sends the rejected input back."""
    detail = [
        {
            "loc": [
                part if isinstance(part, int) or part in KNOWN_FIELDS else "<unknown field>"
                for part in item["loc"]
            ],
            "type": item["type"],
            "msg": item["msg"],
        }
        for item in error.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": detail})


def check_limits(request: ChatRequest, limits: Limits) -> None:
    """Raise HTTP 413 if the input is too large. The input is never echoed back."""
    if len(request.message) > limits.max_message_chars:
        raise HTTPException(
            413, f"message is too long. The limit is {limits.max_message_chars} characters."
        )
    if len(request.documents) > limits.max_documents:
        raise HTTPException(413, f"Too many documents. The limit is {limits.max_documents}.")
    for index, document in enumerate(request.documents):
        if len(document.content) > limits.max_document_chars:
            raise HTTPException(
                413,
                f"documents[{index}] is too long. "
                f"The limit is {limits.max_document_chars} characters.",
            )


def scan_request(request: ChatRequest, layers: list[Layer]) -> list[InputResult]:
    """Run every layer on the message and on every document."""
    inputs = [("message", request.message, Source.USER, ContentType.TEXT)]
    inputs += [
        (f"documents[{index}]", document.content, Source.DOCUMENT, document.type)
        for index, document in enumerate(request.documents)
    ]
    results = []
    for name, text, source, content_type in inputs:
        context = ScanContext(source=source, content_type=content_type)
        for layer in layers:
            result = layer.run(text, context)
            results.append(
                InputResult(input=name, source=source, layer=layer.name, **result.model_dump())
            )
    return results


def create_app(policy_path: Path | str | None = None, backend: Backend | None = None) -> FastAPI:
    # Loading here means a broken policy stops the app at startup.
    policy = load_policy(policy_path)
    layers = build_layers(policy, backend)  # the model itself is loaded on first use
    classifier = next((x for x in layers if isinstance(x, ClassifierLayer)), None)
    app = FastAPI(title="AgentShield", version=__version__)
    app.add_exception_handler(RequestValidationError, safe_validation_error)

    @app.get("/health")
    def health() -> HealthResponse:
        state = classifier.state if classifier else "off"
        return HealthResponse(status="ok", version=__version__, classifier=state)

    # A block verdict is still HTTP 200: the request was handled correctly.
    @app.post("/v1/chat", responses={413: {"description": "Input is too large"}})
    def chat(request: ChatRequest) -> ChatResponse:
        check_limits(request, policy.limits)
        if not layers:
            return ChatResponse(
                verdict=None,
                risk_score=None,
                detection_active=False,
                detail="All input layers are off. Nothing was scanned. No LLM was called.",
                documents_received=len(request.documents),
                results=[],
            )
        results = scan_request(request, layers)
        names = ", ".join(layer.name for layer in layers)
        return ChatResponse(
            verdict=max((r.verdict for r in results), key=STRICTNESS.index),
            risk_score=max(r.risk_score for r in results),
            detection_active=True,
            detail=f"Scanned by: {names}. No LLM was called.",
            documents_received=len(request.documents),
            results=results,
        )

    return app


app = create_app()

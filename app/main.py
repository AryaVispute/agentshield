"""The FastAPI application."""

from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app import __version__
from app.config import Limits, load_policy
from app.layers.rules import RulesLayer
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


def scan_request(request: ChatRequest, rules: RulesLayer) -> list[InputResult]:
    """Scan the message and every document."""
    inputs = [("message", request.message, Source.USER, ContentType.TEXT)]
    inputs += [
        (f"documents[{index}]", document.content, Source.DOCUMENT, document.type)
        for index, document in enumerate(request.documents)
    ]
    results = []
    for name, text, source, content_type in inputs:
        result = rules.run(text, ScanContext(source=source, content_type=content_type))
        results.append(
            InputResult(input=name, source=source, layer=rules.name, **result.model_dump())
        )
    return results


def create_app(policy_path: Path | str | None = None) -> FastAPI:
    # Loading here means a broken policy stops the app at startup.
    policy = load_policy(policy_path)
    rules = RulesLayer(policy.thresholds)
    app = FastAPI(title="AgentShield", version=__version__)
    app.add_exception_handler(RequestValidationError, safe_validation_error)

    @app.get("/health")
    def health() -> HealthResponse:
        return HealthResponse(status="ok", version=__version__)

    # A block verdict is still HTTP 200: the request was handled correctly.
    @app.post("/v1/chat", responses={413: {"description": "Input is too large"}})
    def chat(request: ChatRequest) -> ChatResponse:
        check_limits(request, policy.limits)
        if not policy.layers.rules:
            return ChatResponse(
                verdict=None,
                risk_score=None,
                detection_active=False,
                detail="Rules layer is off. Nothing was scanned. No LLM was called.",
                documents_received=len(request.documents),
                results=[],
            )
        results = scan_request(request, rules)
        return ChatResponse(
            verdict=max((r.verdict for r in results), key=STRICTNESS.index),
            risk_score=max(r.risk_score for r in results),
            detection_active=True,
            detail="Scanned by the rules layer. No LLM was called.",
            documents_received=len(request.documents),
            results=results,
        )

    return app


app = create_app()

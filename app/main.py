"""The FastAPI application."""

from pathlib import Path

from fastapi import FastAPI, HTTPException

from app import __version__
from app.config import Limits, load_policy
from app.models import ChatRequest, ChatResponse, HealthResponse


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


def create_app(policy_path: Path | str | None = None) -> FastAPI:
    # Loading here means a broken policy stops the app at startup.
    policy = load_policy(policy_path)
    app = FastAPI(title="AgentShield", version=__version__)

    @app.get("/health")
    def health() -> HealthResponse:
        return HealthResponse(status="ok", version=__version__)

    @app.post("/v1/chat", responses={413: {"description": "Input is too large"}})
    def chat(request: ChatRequest) -> ChatResponse:
        check_limits(request, policy.limits)
        return ChatResponse(
            status="stub",
            detection_active=False,
            detail="Detection is not active yet. Nothing was scanned and no LLM was called.",
            documents_received=len(request.documents),
        )

    return app


app = create_app()

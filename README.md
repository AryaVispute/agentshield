# AgentShield

A guardrails gateway against prompt injection. **Same AI. Stronger boundaries.**

**Status: chunk 1 (skeleton). Detection is not active yet. Do not use it to protect anything.**

## Run

```bash
uv sync
uv run uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000/docs.

## Endpoints

- `GET /health` returns status and version.
- `POST /v1/chat` validates input. It does not scan it and does not call an LLM.

```bash
curl -s http://127.0.0.1:8000/v1/chat -H 'Content-Type: application/json' \
  -d '{"message": "Summarise this", "documents": [{"type": "html", "content": "<p>Hi</p>"}]}'
```

## Configuration

`policy.yaml` holds layer switches, flag and block thresholds, and input size limits.
The app does not start if the file is invalid.

## Test

```bash
uv run pytest
uv run ruff check .
```

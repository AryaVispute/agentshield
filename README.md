# AgentShield

A guardrails gateway against prompt injection. **Same AI. Stronger boundaries.**

**Status: chunk 2 (rules layer only). Not benchmarked. It misses reworded attacks and blocks some
harmless text. Do not use it to protect anything yet.** See `docs/learning/chunk-02.md`.

## Run

```bash
uv sync
uv run uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000/docs.

## Endpoints

- `GET /health` returns status and version.
- `POST /v1/chat` scans the message and every document with pattern rules and returns a verdict.
  A `block` verdict is HTTP 200. It does not call an LLM.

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

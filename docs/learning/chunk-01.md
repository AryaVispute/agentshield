# Chunk 1: setup and FastAPI skeleton

## What was built
- A Python 3.11 project managed by uv, with pytest and ruff.
- `GET /health` returns the status and version.
- `POST /v1/chat` checks the shape and size of the input. It does **not** detect attacks yet.
- `policy.yaml`: layer switches, thresholds and size limits. A broken file stops the app at startup.
- `app/layers/base.py`: the `Layer` class that every detection layer will use.

## New concepts
- **API and endpoint.** An API is how programs talk to each other. An endpoint is one address
  in it, such as `GET /health`.
- **FastAPI.** Turns Python functions into endpoints and builds the `/docs` test page.
- **Pydantic.** Checks data shapes. `{"message": 42}` is rejected because message must be text.
- **Status codes.** 200 is success. 422 means the input has the wrong shape. 413 means too large.
- **uv.** Installs Python and packages. `uv.lock` records the exact versions.
- **Abstract class.** A template. `Layer()` raises an error. A subclass must write `scan()`.
- **Scan context.** `scan(text, context)` also learns the source (user or document) and the
  content type (text or html). Documents are untrusted.
- **Fail closed.** If a layer crashes, the result is `block`. A broken guard must not let input in.

## The shared result format
Every layer returns `verdict`, `risk_score`, `reason` and `latency_ms`.
A layer writes `scan()`. Callers use `run()`, which adds the time and handles crashes.

## How to run it
```bash
uv sync
uv run uvicorn app.main:app --reload   # then open http://127.0.0.1:8000/docs
uv run pytest
uv run ruff check .
```

## Interview questions

**1. Why do all layers share one result format?**
The gateway can combine any layers with the same code: strictest verdict, highest score.
The benchmark can compare them the same way. A new layer does not change the gateway.

**2. What does "fail closed" mean, and what does it cost?**
A crash counts as `block`. Attacks cannot get through by breaking a layer. The cost is that a
bug can block harmless users until it is fixed.

**3. Why are extra fields in a request rejected?**
If someone types `documets`, silently ignoring it means the document is never scanned.
An error is safer.

## Known limits
- No detection and no LLM call.
- Layer switches and thresholds are validated but nothing uses them yet. Thresholds are not tuned.
- Size limits count characters and are checked after the whole request has been read.
  They do not cap the size of the raw HTTP body.
- A 422 error sends the rejected input back to the caller.

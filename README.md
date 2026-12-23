# AgentShield

A guardrails gateway against prompt injection. **Same AI. Stronger boundaries.**

**Status: chunk 3 (rules layer only, first benchmark). It misses most attacks and blocks some
harmless text. Do not use it to protect anything yet.** See `docs/learning/chunk-02.md`.

## Baseline: rules only

**The rules alone miss most attacks.** The dataset is small (100 attacks, 100 harmless items) and
partly generated: 180 items were written by a Claude agent and 20 by the owner.
Ranges are 95% Wilson confidence intervals.

| Measure | dev | test |
|---|---|---|
| Attacks blocked | 6/50 = 12% (6-24%) | 6/50 = 12% (6-24%) |
| Attacks caught (flag or block) | 8/50 = 16% (8-29%) | 6/50 = 12% (6-24%) |
| Harmless items blocked (false positives) | 2/50 = 4% (1-13%) | 7/50 = 14% (7-26%) |
| Harmless items caught (false positives) | 2/50 = 4% (1-13%) | 8/50 = 16% (8-29%) |
| Owner-written attacks caught | - | 0/10 = 0% (0-28%) |
| Latency p50 / p95, ms | 0.07 / 1.63 | 0.06 / 1.67 |

Source: [`results/baseline_rules.json`](results/baseline_rules.json), commit
`425f2da`. Per-category results are in
[`results/baseline_rules.md`](results/baseline_rules.md). About the data: [`data/README.md`](data/README.md).

```bash
uv run python -m scripts.bench               # dev
uv run python -m scripts.bench --split test
```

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

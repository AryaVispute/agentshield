# AgentShield

A guardrails gateway against prompt injection. **Same AI. Stronger boundaries.**

**Status: chunk 4 (rules and classifier). Detection is weak. Do not use it to protect anything
yet.** Built with Llama.

## Results with the classifier

**Built with Llama.** The classifier is `meta-llama/Llama-Prompt-Guard-2-86M` (see [`NOTICE`](NOTICE)).

**Detection is still weak: most test attacks get through, and many harmless items are stopped.**
The dataset is small (50 attacks and 50 harmless items per split) and entirely AI-written.

Test split, commit `08cca77`, ranges are 95% Wilson intervals:

| Measure | rules | classifier | rules+classifier |
|---|---|---|---|
| Attacks caught | 6/50 = 12% (6-24%) | 12/50 = 24% (14-37%) | 15/50 = 30% (19-44%) |
| Harmless items caught (false positives) | 8/50 = 16% (8-29%) | 14/50 = 28% (17-42%) | 14/50 = 28% (17-42%) |
| Latency p50 / p95, ms | 0.1 / 2.4 | 35.7 / 482.5 | 35.8 / 484.9 |

Adding the classifier to the rules caught 9 more attacks and
6 more harmless items (out of 50 each).

One harmless 100,000 character document took 16.3 s
in the classifier on the test machine (MacBook, CPU).

### How the model was chosen (dev split)

| Model | Attacks caught | False positives | p50, ms | Peak memory, MB |
|---|---|---|---|---|
| Llama-Prompt-Guard-2-22M | 3/50 = 6% (2-16%) | 0/50 = 0% (0-7%) | 10 | 756 |
| Llama-Prompt-Guard-2-86M | 13/50 = 26% (16-40%) | 3/50 = 6% (2-16%) | 37 | 1375 |
| deberta-v3-base-prompt-injection-v2 | 44/50 = 88% (76-94%) | 15/50 = 30% (19-44%) | 35 | 1099 |

The rule was fixed before the results: at most 5 of 50 harmless dev items wrongly caught, then the
most attacks. ProtectAI's model caught far more attacks but broke that limit.
Details: [`results/model_comparison.md`](results/model_comparison.md) and
[`results/results.md`](results/results.md).

## Baseline: rules only

**The rules alone miss most attacks.** The dataset is small (100 attacks, 100 harmless items) and
entirely AI-written: no item was written by a person.
Ranges are 95% Wilson confidence intervals.

| Measure | dev | test |
|---|---|---|
| Attacks blocked | 6/50 = 12% (6-24%) | 6/50 = 12% (6-24%) |
| Attacks caught (flag or block) | 8/50 = 16% (8-29%) | 6/50 = 12% (6-24%) |
| Harmless items blocked (false positives) | 2/50 = 4% (1-13%) | 7/50 = 14% (7-26%) |
| Harmless items caught (false positives) | 2/50 = 4% (1-13%) | 8/50 = 16% (8-29%) |
| Latency p50 / p95, ms | 0.07 / 1.72 | 0.07 / 1.86 |

Source: [`results/baseline_rules.json`](results/baseline_rules.json), commit
`057e471`. Per-category results are in
[`results/baseline_rules.md`](results/baseline_rules.md). About the data: [`data/README.md`](data/README.md).

```bash
uv run python -m scripts.bench               # dev
uv run python -m scripts.bench --split test
```

## Run

```bash
uv sync
uv run python -m scripts.download_model   # once; see below
uv run uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000/docs.

The model is gated: request access on its Hugging Face page and log in once before downloading.
Without the model the classifier blocks every request, with a setup instruction in the reason.

## Endpoints

- `GET /health` returns status, version and the classifier state: `off`, `not_loaded`, `ready` or
  `failed`.
- `POST /v1/chat` scans the message and every document with pattern rules and the classifier,
  and returns a result for each layer and input.
  A `block` verdict is HTTP 200. It does not call an LLM.

```bash
curl -s http://127.0.0.1:8000/v1/chat -H 'Content-Type: application/json' \
  -d '{"message": "Summarise this", "documents": [{"type": "html", "content": "<p>Hi</p>"}]}'
```

## Configuration

`policy.yaml` holds layer switches, the classifier model and its pinned revision, flag and block thresholds, and input size limits.
The app does not start if the file is invalid.

## Test

```bash
uv run pytest            # fake model, no download
uv run pytest -m slow    # real model
uv run ruff check .
```

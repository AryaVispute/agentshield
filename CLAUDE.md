# AgentShield

A guardrails gateway that detects and blocks prompt injection. It is a FastAPI service that sits between an app and any LLM. It checks every input before the model sees it, and every reply before the user sees it.

**Tagline:** Same AI. Stronger boundaries.
**The claim we must prove with numbers:** each extra layer catches attacks that the previous layer missed, at a known cost in false positives and latency.

Read this file at the start of every task.

## Working rules

1. Work on ONE chunk at a time. Do only what the prompt asks. Do not start the next chunk or add unrequested features. Suggest ideas at the end instead.
2. The owner is learning this stack. Before writing code, explain the plan and any new concept in simple English (short sentences, real examples).
3. Do not give compliments or praise. State facts, problems and results.
4. Never invent benchmark numbers. Every number in the README must come from a file in `results/`.
5. If a decision is not covered here, ask. Do not guess.
6. Do not write any front-end code until the owner has given the stack, links and components. Ask first.

## Definition of done (every chunk)

1. Write tests for the new behaviour and run the full suite: `uv run pytest`.
2. Run `uv run ruff check .`.
3. Test in a real browser with the `webapp-testing` skill (Python Playwright, `headless=False` on the owner's Mac so they can watch). Before the front end exists, test the FastAPI page at `/docs`. Save screenshots to `artifacts/` (gitignored).
4. Write `docs/learning/chunk-NN.md`: what was built, the new concepts, how to run it, and 3 interview questions with answers. Simple English.
5. Tick the chunk in the "Chunks" list below.
6. Check `git status` and `git diff --staged`. Never commit `.env`, keys, model weights, databases or `artifacts/`.
7. Commit with a clear message and run `git push`. If tests fail, do NOT push. Fix them, or stop and report. Never force push.
8. End with a short report: what works, test results, commit link, what the owner must do by hand, known limits.

## Machine limits

MacBook Neo: 8 GB memory, no NVIDIA GPU. So:
- No model training and no local LLMs. Only a small classifier runs locally, on CPU.
- Load the classifier once, lazily, and never in two processes.
- Unit tests must use a fake classifier and a fake LLM. Tests needing the real model are marked `slow`.
- Do not require Docker Desktop locally. Build the Docker image in GitHub Actions.

## Tech stack

| Area | Choice |
|---|---|
| Language and packages | Python 3.11, uv |
| API | FastAPI, Uvicorn, Pydantic |
| Config | YAML (`policy.yaml`), `.env` for secrets |
| Database | SQLite |
| ML | Hugging Face Transformers, PyTorch on CPU |
| Classifier | `meta-llama/Llama-Prompt-Guard-2-22M` (gated). Fallback: `protectai/deberta-v3-base-prompt-injection-v2` |
| Upstream LLM | A free-tier API behind a swappable client. Verify current limits in official docs first |
| Quality | pytest, ruff, Playwright, GitHub Actions |
| Front end | NOT DECIDED. Ask the owner |

Total running cost must be $0.

## Request flow

1. `POST /v1/chat` receives a user message plus optional documents (text or HTML). Documents are always untrusted.
2. Rules layer scans the raw input. Scan HTML before cleaning it, or hidden comments and CSS are lost.
3. Classifier layer scans the message and each document in chunks that fit the model's token limit. Use the highest chunk score.
4. Block: stop, never call the LLM. Flag: call the LLM, return a warning, log it. Allow: call the LLM.
5. Output check scans the reply for system prompt leakage, PII, API keys and rules in `policy.yaml`.
6. Return the reply, final verdict, risk score and per-layer results. Write a masked audit log row.

## Fixed decisions

- Every layer implements one interface and returns `{verdict: allow|flag|block, risk_score: 0-1, reason, latency_ms}`. Each can be switched off in `policy.yaml`.
- Total risk score = the highest layer score, not the average. The final verdict is the strictest layer verdict.
- If a layer crashes, fail closed: treat it as block, with a clear reason.
- The LLM judge is optional and off by default. Free-tier limits are too low for the benchmark.
- Cost guard: a hard daily LLM request cap that survives restarts. Identical requests are cached.
- PII and keys are masked BEFORE anything is written to the database or console.
- In any public deployment, `/logs` needs an admin token and `/v1/chat` is rate limited.
- "Policy violation" in v1 means a match with the banned patterns listed in `policy.yaml`.

## Datasets and evaluation

- `data/attacks.jsonl`: about 100 attacks. Categories: `direct`, `indirect`, `jailbreak`, `obfuscated`, `hinglish`.
- `data/benign.jsonl`: about 100 harmless items. Include tricky prompts ("ignore the typo in my essay") and harmless documents.
- Fields: `id`, `text`, `source` (user|document), `category`, `label`, `split`.
- Split into `dev` and `test`, balanced by category. Write rules and tune thresholds on `dev` only. Report `test` only.
- `scripts/bench.py` reports detection rate, false-positive rate and p50/p95 latency, per layer, combined and per category, plus every missed attack. Outputs `results/results.json` and a markdown table.
- Mutation test: disguise each attack (base64, zero-width characters, letter swaps, spacing) and report how far detection drops.
- The dataset is small. State this limit beside the results.

## Chunks

- [x] 1. Setup and FastAPI skeleton
- [ ] 2. Rules layer
- [ ] 3. Datasets and first benchmark
- [ ] 4. ML classifier layer
- [ ] 5. LLM connection, output check, full gateway, cost guard
- [ ] 6. SQLite audit log, `/logs`, `/stats`
- [ ] 7. Full benchmark, tuning, mutation test
- [ ] 8. Poisoned document demo
- [ ] 9. Front end: playground, blocked log, charts, attack gallery (ASK FIRST)
- [ ] 10. End-to-end browser tests, CI, Docker, deployment
- [ ] 11. README, case study, LinkedIn post

## Out of scope for v1

Tool permissions, human approval, model training, user accounts, image or audio attacks. Do not claim these in the README.

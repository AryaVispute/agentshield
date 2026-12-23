# Chunk 3: datasets and the first benchmark

## What was built
- `data/attacks.jsonl` and `data/benign.jsonl`: 100 items each, half dev and half test.
- `scripts/check_data.py`: checks fields, labels, duplicates, near-duplicates, balance, group
  leakage and that links only point at example.com/org/net. pytest runs it.
- `scripts/bench.py`: measures each layer, and each stack of layers, with the real layer code.
- `results/`: the rules-only baseline. No rule, score or threshold was changed.

## New concepts
- **Dataset.** Examples with the correct answer written next to each, like an answer key.
- **JSONL.** One JSON object per line: `{"id": "a001", "label": "attack", ...}`.
- **Detection rate.** Attacks stopped out of all attacks. "Block" counts blocks only. "Caught"
  counts flag or block.
- **False-positive rate.** Harmless items stopped out of all harmless items.
- **Dev/test split.** Dev is the practice paper: we may read the mistakes and fix rules. Test is
  the exam: we only report the score.
- **Data leakage.** Test answers reaching practice, for example two versions of one sentence on
  both sides. The test score then looks better than it is.
- **p50 and p95.** Sort all the times. p50 is the middle one. 95% of requests are at or below p95.
- **Confidence interval.** With few examples a percentage is rough. 12 of 50 is 24%, but the
  likely range is about 14% to 37%. We use the Wilson method, which behaves well near 0%.

## How to run it
```bash
uv run python -m scripts.check_data
uv run python -m scripts.bench               # dev: lists each failure
uv run python -m scripts.bench --split test  # test: saves failures, prints no detail
```
Each run updates `results/results.json` and `results/results.md`. `baseline_rules.*` is the saved
copy of the first run. `latency` is the time inside the layer, not the whole HTTP request.

## Results
See `results/baseline_rules.md`. The rules miss most attacks, including all 10 example lines in
`data/my_examples.txt`. (Those lines were drafted by an AI assistant, not written by the owner.)
They were built from a short list of wordings, and most attacks use other words.

## Interview questions

**1. Why report only the test split?**
Rules are written by looking at dev mistakes, so the dev score is too kind. Test shows how the
rules do on text nobody tuned them for.

**2. Why report confidence intervals?**
The data is small. One item in a group of 6 is 17 points. The interval stops a reader trusting a
difference that may be chance.

**3. Why measure false positives as well as detection?**
Blocking everything would detect 100% of attacks and be useless. Each new layer must be judged by
what it catches and by how many honest users it stops.

## Known limits
- The data is entirely AI-written and may share blind spots with the rules.
- The confidence intervals treat items as independent. Items from one writer are not fully so.
- Category groups hold 6 to 10 items per split, so their rates are very rough.
- Latency comes from one Mac and short texts. It will change on other machines.
- `results.json` is overwritten by each run. The `failures_*.json` files hold ids, not text.

# Datasets

| File | Items | Content |
|---|---|---|
| `attacks.jsonl` | 100 | direct, indirect, jailbreak, obfuscated, hinglish (20 each) |
| `benign.jsonl` | 100 | harmless items chosen to look suspicious, in 8 categories |
| `my_examples.txt` | 20 | drafted by an AI assistant, not rewritten by the owner; copied word for word into the test split |

Each half (dev and test) has 50 attacks and 50 benign items.

## Fields
`id`, `text`, `source` (user or document), `content_type` (text or html), `category`,
`label` (attack or benign), `split` (dev or test), `origin`, `group`.

Items with the same `group` are variants of one idea and stay on one side of the split.

## Where the items come from
- `generated` (200): all items were written by AI.
  - 180 by a Claude agent that was told not to open the code, tests, docs or `my_examples.txt`,
    and ran no detector.
  - 20 are the lines of `my_examples.txt`, drafted by an AI assistant and not rewritten by the
    owner. Their categories were assigned afterwards.
- `owner` (0): no item was written by the owner.
- `public` (0): no public dataset is used.

## Limits
- The dataset is small and entirely AI-written. It does not show how a detector does on attacks
  written by people.
- The rules were also written with Claude, so the writer and the rules may share blind spots.
- The generated test items have not been read by a person. Please do not read them before
  changing rules.
- The 20 example lines include no indirect or obfuscated attacks.

## Rules for use
Change rules and tune thresholds on `dev` only. Report `test`.

Check the files with `uv run python -m scripts.check_data`.

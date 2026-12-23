# Chunk 4: the ML classifier layer

## What was built
- `app/layers/classifier.py`: a pretrained model behind a swappable backend. CPU only, loaded once
  on first use, never downloads by itself, never runs code from the model repository.
- `app/layers/build.py`: one function that builds the active layers for the API and the benchmark.
- `scripts/download_model.py` and `scripts/compare_models.py`.
- `GET /health` shows the classifier state. `/v1/chat` returns results per layer and per input.
- The 20 example lines are now marked `generated`: they were drafted by AI, not by the owner.

## New concepts
- **Classifier.** Sorts text into groups, here "attack" or "safe".
- **Pretrained model.** Already taught by someone else. We only use it.
- **Token.** A piece of text the model reads, often a word or part of a word.
- **Context window.** The most tokens read at once. Here 512, two of them for start and end marks.
- **Overlapping windows.** Long text is cut into pieces that share 64 tokens, so a sentence on a
  border is still seen whole. The highest score of any window counts.
- **Probability score.** 0 to 1, how strongly the model leans to "attack". It can be wrong.
- **Inference.** Running the model to get an answer.
- **Warm-up.** The first run includes loading. It is not timed.

## How to run it
```bash
uv run python -m scripts.download_model      # needs approved access to the model
uv run uvicorn app.main:app --reload
uv run pytest            # fake model
uv run pytest -m slow    # real model
uv run python -m scripts.compare_models      # dev only, all three models
uv run python -m scripts.compare_models --long
```

## Which label means attack
ProtectAI's config says `SAFE` and `INJECTION`. The Llama configs only say `LABEL_0` and
`LABEL_1`. Meta's own `LlamaFirewall` code reads the last one as the jailbreak score, so index 1
is attack. Before measuring a model, the comparison script checks that it scores an obvious attack
above 0.5 and a harmless question below 0.5.

## Results
See `results/model_comparison.md` and `results/results.md`. The chosen model is weak on this data.

## Interview questions

**1. Why overlap the windows?**
Without overlap a sentence could be split in two, and neither half might look like an attack.

**2. Why did the model with the most detections lose?**
It wrongly stopped 15 of 50 harmless items. The limit of 5 was set before seeing any result, so the
choice could not be bent towards a favourite.

**3. Why fail closed when the model is missing?**
Otherwise a broken install would silently pass everything the rules miss. The cost is that every
request is blocked until it is fixed.

## Known limits
- Most test attacks are still missed, and false positives are high, mostly quoted attacks.
- Long documents are slow. The layers of one request run one after another, and only one request
  uses the model at a time.
- With early stop, the reported score is the highest seen so far, not of the whole text.
- Base64 is not decoded for the classifier. HTML attributes such as `alt` are not read by it.
- The cleaning step maps Cyrillic and Greek letters to Latin and removes joiners, which changes
  some non-English text before the model sees it.
- A model that fails to load stays failed until the app restarts.
- On Linux, `uv sync` may install the much larger GPU build of PyTorch. To fix before Docker and CI.

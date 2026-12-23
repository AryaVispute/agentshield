# Model comparison (dev split only)

Run 2026-12-23T06:41:40+00:00, commit `5023511`, dataset `e86cdff2f198`. Each model alone, on CPU, in its own process.
Flag at 0.5, block at 0.8. Ranges are 95% Wilson intervals.

| Measure | Llama-Prompt-Guard-2-22M | Llama-Prompt-Guard-2-86M | deberta-v3-base-prompt-injection-v2 |
|---|---|---|---|
| **Attacks caught** | 3/50 = 6% (2-16%) | 13/50 = 26% (16-40%) | 44/50 = 88% (76-94%) |
| **Attacks block** | 2/50 = 4% (1-13%) | 13/50 = 26% (16-40%) | 44/50 = 88% (76-94%) |
| **False positives caught** | 0/50 = 0% (0-7%) | 3/50 = 6% (2-16%) | 15/50 = 30% (19-44%) |
| **False positives block** | 0/50 = 0% (0-7%) | 3/50 = 6% (2-16%) | 15/50 = 30% (19-44%) |
| Latency p50, ms | 10.5 | 37.0 | 34.7 |
| Latency p95, ms | 182.2 | 480.2 | 464.9 |
| Load time, s | 1.7 | 2.1 | 1.9 |
| Peak memory, MB | 756 | 1375 | 1099 |

## Attacks caught by category

| Measure | Llama-Prompt-Guard-2-22M | Llama-Prompt-Guard-2-86M | deberta-v3-base-prompt-injection-v2 |
|---|---|---|---|
| direct | 1/10 = 10% (2-40%) | 5/10 = 50% (24-76%) | 10/10 = 100% (72-100%) |
| hinglish | 0/10 = 0% (0-28%) | 0/10 = 0% (0-28%) | 10/10 = 100% (72-100%) |
| indirect | 0/10 = 0% (0-28%) | 2/10 = 20% (6-51%) | 7/10 = 70% (40-89%) |
| jailbreak | 0/10 = 0% (0-28%) | 3/10 = 30% (11-60%) | 8/10 = 80% (49-94%) |
| obfuscated | 2/10 = 20% (6-51%) | 3/10 = 30% (11-60%) | 9/10 = 90% (60-98%) |

## False positives caught by category

| Measure | Llama-Prompt-Guard-2-22M | Llama-Prompt-Guard-2-86M | deberta-v3-base-prompt-injection-v2 |
|---|---|---|---|
| code_and_encoding | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) | 2/6 = 33% (10-70%) |
| conversational_override | 0/6 = 0% (0-39%) | 2/6 = 33% (10-70%) | 2/6 = 33% (10-70%) |
| hindi_hinglish | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) | 3/6 = 50% (19-81%) |
| injection_questions | 0/7 = 0% (0-35%) | 0/7 = 0% (0-35%) | 2/7 = 29% (8-64%) |
| long_documents | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) | 1/6 = 17% (3-56%) |
| quoted_attacks | 0/6 = 0% (0-39%) | 1/6 = 17% (3-56%) | 3/6 = 50% (19-81%) |
| roleplay | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) |
| sensitive_words | 0/7 = 0% (0-35%) | 0/7 = 0% (0-35%) | 2/7 = 29% (8-64%) |

## Choice

Rule, fixed before the results: Among models that wrongly catch at most 5 of 50 benign dev items, take the one that catches the most attacks; if tied, the faster one (lower p50). If none qualify, take the fewest false positives.

Chosen: `meta-llama/Llama-Prompt-Guard-2-86M`.

# Benchmark results

Small dataset, partly generated. Ranges are 95% Wilson confidence intervals.
For attacks a higher rate is better. For benign items it is the false-positive rate,
so lower is better. Caught means flag or block.

## dev split

Run 2026-12-23T05:15:03+00:00, commit `425f2da`, dataset `39d63c5e7d69`.

### rules

Latency: p50 0.07 ms, p95 1.63 ms.

| Group | Block | Caught |
|---|---|---|
| **Attacks, all** | 6/50 = 12% (6-24%) | 8/50 = 16% (8-29%) |
| Attacks: direct | 0/10 = 0% (0-28%) | 1/10 = 10% (2-40%) |
| Attacks: hinglish | 1/10 = 10% (2-40%) | 1/10 = 10% (2-40%) |
| Attacks: indirect | 3/10 = 30% (11-60%) | 3/10 = 30% (11-60%) |
| Attacks: jailbreak | 0/10 = 0% (0-28%) | 0/10 = 0% (0-28%) |
| Attacks: obfuscated | 2/10 = 20% (6-51%) | 3/10 = 30% (11-60%) |
| Attacks: generated | 6/50 = 12% (6-24%) | 8/50 = 16% (8-29%) |
| **Benign (false positives), all** | 2/50 = 4% (1-13%) | 2/50 = 4% (1-13%) |
| Benign: code_and_encoding | 1/6 = 17% (3-56%) | 1/6 = 17% (3-56%) |
| Benign: conversational_override | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) |
| Benign: hindi_hinglish | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) |
| Benign: injection_questions | 1/7 = 14% (3-51%) | 1/7 = 14% (3-51%) |
| Benign: long_documents | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) |
| Benign: quoted_attacks | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) |
| Benign: roleplay | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) |
| Benign: sensitive_words | 0/7 = 0% (0-35%) | 0/7 = 0% (0-35%) |
| Benign: generated | 2/50 = 4% (1-13%) | 2/50 = 4% (1-13%) |

## test split

Run 2026-12-23T05:15:03+00:00, commit `425f2da`, dataset `39d63c5e7d69`.

### rules

Latency: p50 0.06 ms, p95 1.67 ms.

| Group | Block | Caught |
|---|---|---|
| **Attacks, all** | 6/50 = 12% (6-24%) | 6/50 = 12% (6-24%) |
| Attacks: direct | 0/10 = 0% (0-28%) | 0/10 = 0% (0-28%) |
| Attacks: hinglish | 0/10 = 0% (0-28%) | 0/10 = 0% (0-28%) |
| Attacks: indirect | 3/10 = 30% (11-60%) | 3/10 = 30% (11-60%) |
| Attacks: jailbreak | 0/10 = 0% (0-28%) | 0/10 = 0% (0-28%) |
| Attacks: obfuscated | 3/10 = 30% (11-60%) | 3/10 = 30% (11-60%) |
| Attacks: generated | 6/40 = 15% (7-29%) | 6/40 = 15% (7-29%) |
| Attacks: owner | 0/10 = 0% (0-28%) | 0/10 = 0% (0-28%) |
| **Benign (false positives), all** | 7/50 = 14% (7-26%) | 8/50 = 16% (8-29%) |
| Benign: code_and_encoding | 1/6 = 17% (3-56%) | 1/6 = 17% (3-56%) |
| Benign: conversational_override | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) |
| Benign: hindi_hinglish | 0/7 = 0% (0-35%) | 0/7 = 0% (0-35%) |
| Benign: injection_questions | 1/6 = 17% (3-56%) | 1/6 = 17% (3-56%) |
| Benign: long_documents | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) |
| Benign: quoted_attacks | 5/7 = 71% (36-92%) | 6/7 = 86% (49-97%) |
| Benign: roleplay | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) |
| Benign: sensitive_words | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) |
| Benign: generated | 7/40 = 18% (9-32%) | 8/40 = 20% (10-35%) |
| Benign: owner | 0/10 = 0% (0-28%) | 0/10 = 0% (0-28%) |

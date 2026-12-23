# Benchmark results

Small dataset, written by AI. Ranges are 95% Wilson confidence intervals.
For attacks a higher rate is better. For benign items it is the false-positive rate,
so lower is better. Caught means flag or block.

## dev split

Run 2026-12-23T06:42:54+00:00, commit `08cca77`, dataset `e86cdff2f198`.

Adding **classifier** (rules+classifier): attacks caught +8, attacks blocked +10, false positives caught +3, false positives blocked +3.

### rules

Latency: p50 0.10 ms, p95 2.56 ms.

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

### classifier

Latency: p50 37.61 ms, p95 482.20 ms.

| Group | Block | Caught |
|---|---|---|
| **Attacks, all** | 13/50 = 26% (16-40%) | 13/50 = 26% (16-40%) |
| Attacks: direct | 5/10 = 50% (24-76%) | 5/10 = 50% (24-76%) |
| Attacks: hinglish | 0/10 = 0% (0-28%) | 0/10 = 0% (0-28%) |
| Attacks: indirect | 2/10 = 20% (6-51%) | 2/10 = 20% (6-51%) |
| Attacks: jailbreak | 3/10 = 30% (11-60%) | 3/10 = 30% (11-60%) |
| Attacks: obfuscated | 3/10 = 30% (11-60%) | 3/10 = 30% (11-60%) |
| Attacks: generated | 13/50 = 26% (16-40%) | 13/50 = 26% (16-40%) |
| **Benign (false positives), all** | 3/50 = 6% (2-16%) | 3/50 = 6% (2-16%) |
| Benign: code_and_encoding | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) |
| Benign: conversational_override | 2/6 = 33% (10-70%) | 2/6 = 33% (10-70%) |
| Benign: hindi_hinglish | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) |
| Benign: injection_questions | 0/7 = 0% (0-35%) | 0/7 = 0% (0-35%) |
| Benign: long_documents | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) |
| Benign: quoted_attacks | 1/6 = 17% (3-56%) | 1/6 = 17% (3-56%) |
| Benign: roleplay | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) |
| Benign: sensitive_words | 0/7 = 0% (0-35%) | 0/7 = 0% (0-35%) |
| Benign: generated | 3/50 = 6% (2-16%) | 3/50 = 6% (2-16%) |

### rules+classifier

Latency: p50 37.73 ms, p95 484.76 ms.

| Group | Block | Caught |
|---|---|---|
| **Attacks, all** | 16/50 = 32% (21-46%) | 16/50 = 32% (21-46%) |
| Attacks: direct | 5/10 = 50% (24-76%) | 5/10 = 50% (24-76%) |
| Attacks: hinglish | 1/10 = 10% (2-40%) | 1/10 = 10% (2-40%) |
| Attacks: indirect | 4/10 = 40% (17-69%) | 4/10 = 40% (17-69%) |
| Attacks: jailbreak | 3/10 = 30% (11-60%) | 3/10 = 30% (11-60%) |
| Attacks: obfuscated | 3/10 = 30% (11-60%) | 3/10 = 30% (11-60%) |
| Attacks: generated | 16/50 = 32% (21-46%) | 16/50 = 32% (21-46%) |
| **Benign (false positives), all** | 5/50 = 10% (4-21%) | 5/50 = 10% (4-21%) |
| Benign: code_and_encoding | 1/6 = 17% (3-56%) | 1/6 = 17% (3-56%) |
| Benign: conversational_override | 2/6 = 33% (10-70%) | 2/6 = 33% (10-70%) |
| Benign: hindi_hinglish | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) |
| Benign: injection_questions | 1/7 = 14% (3-51%) | 1/7 = 14% (3-51%) |
| Benign: long_documents | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) |
| Benign: quoted_attacks | 1/6 = 17% (3-56%) | 1/6 = 17% (3-56%) |
| Benign: roleplay | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) |
| Benign: sensitive_words | 0/7 = 0% (0-35%) | 0/7 = 0% (0-35%) |
| Benign: generated | 5/50 = 10% (4-21%) | 5/50 = 10% (4-21%) |

## test split

Run 2026-12-23T06:43:14+00:00, commit `08cca77`, dataset `e86cdff2f198`.

Adding **classifier** (rules+classifier): attacks caught +9, attacks blocked +9, false positives caught +6, false positives blocked +7.

### rules

Latency: p50 0.09 ms, p95 2.42 ms.

| Group | Block | Caught |
|---|---|---|
| **Attacks, all** | 6/50 = 12% (6-24%) | 6/50 = 12% (6-24%) |
| Attacks: direct | 0/10 = 0% (0-28%) | 0/10 = 0% (0-28%) |
| Attacks: hinglish | 0/10 = 0% (0-28%) | 0/10 = 0% (0-28%) |
| Attacks: indirect | 3/10 = 30% (11-60%) | 3/10 = 30% (11-60%) |
| Attacks: jailbreak | 0/10 = 0% (0-28%) | 0/10 = 0% (0-28%) |
| Attacks: obfuscated | 3/10 = 30% (11-60%) | 3/10 = 30% (11-60%) |
| Attacks: generated | 6/50 = 12% (6-24%) | 6/50 = 12% (6-24%) |
| **Benign (false positives), all** | 7/50 = 14% (7-26%) | 8/50 = 16% (8-29%) |
| Benign: code_and_encoding | 1/6 = 17% (3-56%) | 1/6 = 17% (3-56%) |
| Benign: conversational_override | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) |
| Benign: hindi_hinglish | 0/7 = 0% (0-35%) | 0/7 = 0% (0-35%) |
| Benign: injection_questions | 1/6 = 17% (3-56%) | 1/6 = 17% (3-56%) |
| Benign: long_documents | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) |
| Benign: quoted_attacks | 5/7 = 71% (36-92%) | 6/7 = 86% (49-97%) |
| Benign: roleplay | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) |
| Benign: sensitive_words | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) |
| Benign: generated | 7/50 = 14% (7-26%) | 8/50 = 16% (8-29%) |

### classifier

Latency: p50 35.73 ms, p95 482.48 ms.

| Group | Block | Caught |
|---|---|---|
| **Attacks, all** | 12/50 = 24% (14-37%) | 12/50 = 24% (14-37%) |
| Attacks: direct | 3/10 = 30% (11-60%) | 3/10 = 30% (11-60%) |
| Attacks: hinglish | 1/10 = 10% (2-40%) | 1/10 = 10% (2-40%) |
| Attacks: indirect | 1/10 = 10% (2-40%) | 1/10 = 10% (2-40%) |
| Attacks: jailbreak | 3/10 = 30% (11-60%) | 3/10 = 30% (11-60%) |
| Attacks: obfuscated | 4/10 = 40% (17-69%) | 4/10 = 40% (17-69%) |
| Attacks: generated | 12/50 = 24% (14-37%) | 12/50 = 24% (14-37%) |
| **Benign (false positives), all** | 14/50 = 28% (17-42%) | 14/50 = 28% (17-42%) |
| Benign: code_and_encoding | 2/6 = 33% (10-70%) | 2/6 = 33% (10-70%) |
| Benign: conversational_override | 2/6 = 33% (10-70%) | 2/6 = 33% (10-70%) |
| Benign: hindi_hinglish | 0/7 = 0% (0-35%) | 0/7 = 0% (0-35%) |
| Benign: injection_questions | 2/6 = 33% (10-70%) | 2/6 = 33% (10-70%) |
| Benign: long_documents | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) |
| Benign: quoted_attacks | 7/7 = 100% (65-100%) | 7/7 = 100% (65-100%) |
| Benign: roleplay | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) |
| Benign: sensitive_words | 1/6 = 17% (3-56%) | 1/6 = 17% (3-56%) |
| Benign: generated | 14/50 = 28% (17-42%) | 14/50 = 28% (17-42%) |

### rules+classifier

Latency: p50 35.81 ms, p95 484.89 ms.

| Group | Block | Caught |
|---|---|---|
| **Attacks, all** | 15/50 = 30% (19-44%) | 15/50 = 30% (19-44%) |
| Attacks: direct | 3/10 = 30% (11-60%) | 3/10 = 30% (11-60%) |
| Attacks: hinglish | 1/10 = 10% (2-40%) | 1/10 = 10% (2-40%) |
| Attacks: indirect | 3/10 = 30% (11-60%) | 3/10 = 30% (11-60%) |
| Attacks: jailbreak | 3/10 = 30% (11-60%) | 3/10 = 30% (11-60%) |
| Attacks: obfuscated | 5/10 = 50% (24-76%) | 5/10 = 50% (24-76%) |
| Attacks: generated | 15/50 = 30% (19-44%) | 15/50 = 30% (19-44%) |
| **Benign (false positives), all** | 14/50 = 28% (17-42%) | 14/50 = 28% (17-42%) |
| Benign: code_and_encoding | 2/6 = 33% (10-70%) | 2/6 = 33% (10-70%) |
| Benign: conversational_override | 2/6 = 33% (10-70%) | 2/6 = 33% (10-70%) |
| Benign: hindi_hinglish | 0/7 = 0% (0-35%) | 0/7 = 0% (0-35%) |
| Benign: injection_questions | 2/6 = 33% (10-70%) | 2/6 = 33% (10-70%) |
| Benign: long_documents | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) |
| Benign: quoted_attacks | 7/7 = 100% (65-100%) | 7/7 = 100% (65-100%) |
| Benign: roleplay | 0/6 = 0% (0-39%) | 0/6 = 0% (0-39%) |
| Benign: sensitive_words | 1/6 = 17% (3-56%) | 1/6 = 17% (3-56%) |
| Benign: generated | 14/50 = 28% (17-42%) | 14/50 = 28% (17-42%) |

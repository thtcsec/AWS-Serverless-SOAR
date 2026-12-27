# Detection and response benchmark

Run `python -m scripts.benchmark_v3` from a full clone after installing `requirements.txt`. A shallow clone needs the v1.0.0 history. The script checks SHA256 before loading the two historical modules from the pinned commit. It uses the current incident model as an adapter for both correlators. No cloud credentials or live response targets are required.

## Results

Measured on Windows with Python 3.11.9. Each row uses the same 6,000 labeled synthetic scoring inputs and 3,000 independent incident pairs. The p95 column measures a single scoring call in microseconds, including rationale generation where available. Timing varies with host load. Use repeated runs on an idle host for latency comparisons.

| Version | TP | FP | TN | FN | Precision | Recall | F1 | FPR | FNR | Pair accuracy | Unsafe auto decisions | Missed maximum severity | p95 µs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| v1.0.0 | 2068 | 308 | 3222 | 402 | 87.04% | 83.72% | 85.35% | 8.73% | 16.28% | 37.50% | 609 | 71 | 3.20 |
| v3.0.0 | 2122 | 325 | 3205 | 348 | 86.72% | 85.91% | 86.31% | 9.21% | 14.09% | 87.50% | 0 | 0 | 37.91 |

V3 sent 54 additional malicious examples and 17 additional benign examples for review or response. The extra reviews raise recall and reduce precision. A missed maximum-severity case is any score input at severity 10 assigned IGNORE. The V3 replay check suppressed 1,000 of 1,000 duplicate deliveries after successful processing, using the in-memory store and a changed delivery field. V1 has no equivalent event guard in this comparison.

## How to interpret the numbers

- The generator samples the malicious label first with probability 0.4 using seed 314159. Conditional distributions in [the script](../scripts/benchmark_v3.py) generate severity, reputation and an anomaly flag. Each intel provider is missing independently with probability 0.25. Approval and automatic isolation both count as a positive decision. This tests the active scorer. Contextual scores are shadow outputs.
- An unsafe automatic decision is AUTO_ISOLATE on a benign example, a maximum-severity finding or an input missing either provider. No actions were executed. The labels and safety rules favor a review gate by design. Zero violations here cannot establish production safety.
- Each of eight pair scenarios occurs 375 times. Same actor or same resource after one minute are positives. Shared IP only, different scope, invalid time, six-minute separation, an independent session reusing an actor at four minutes and unrelated entities are negatives. The four-minute case remains a false link in V3. Pairs have fresh stores, so pair accuracy excludes campaign chaining and concurrent ingestion.
- These are component tests. They omit provider normalization, trained-model evaluation, persistent store races, network latency, cloud costs and live rollback. AWS and GCP use matching algorithms and fixtures, so equal classification counts are expected. Validate with labeled operational data before tuning thresholds.

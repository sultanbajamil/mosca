# Empirical Evaluation

This document describes MOSCA's reproducible evaluation methodology, ground-truth corpus, performance benchmarks, sensitivity analyses, and threats to validity. Every number reported here is generated directly from the codebase by running:

```bash
npm run eval
# or via the CLI:
node bin/mosca.js eval --out evaluation --latex evaluation/tables.tex
```

Outputs are written to [`evaluation/results.json`](../evaluation/results.json) and publication-ready `booktabs` LaTeX tables to [`evaluation/tables.tex`](../evaluation/tables.tex).

---

## 1. Ground-Truth Corpus Design

Static security scanners are trivial to flatter if tested only on positive signatures. To measure real discriminative power, [`evaluation/ground-truth.json`](../evaluation/ground-truth.json) defines **44 labeled cases** across all four static layers:

| Layer | True Positives (TP) | True Negatives (TN) | Total | Coverage |
| --- | ---: | ---: | ---: | --- |
| `source` | 14 | 10 | 24 | JS, TS, Python, Go, Java, Rust, C, C#; tricky comment/docstring/identifier decoys, safe SHA-384/AES-256-GCM, positive PQC API calls |
| `config` | 5 | 5 | 10 | nginx, sshd, OpenSSL, Terraform, Istio; hardened TLS 1.3/PQC-hybrid configs, negated `!aNULL:!MD5` lists, non-crypto YAML |
| `artifact` | 4 | 2 | 6 | JWK/JWKS, `authorized_keys`, compact JOSE/JWT, 1024-bit RSA PEM; plain JSON/text decoys |
| `dependency` | 2 | 2 | 4 | npm `package-lock.json`, Python `requirements.txt`; `@noble/post-quantum` positive control, non-crypto `lodash` |
| **Total** | **25** | **19** | **44** | **All static MOSCA layers** |

A TP case passes only if every expected vulnerable algorithm ID is reported as an actionable finding. A TN case passes only if **zero** actionable findings are emitted (positive PQC controls such as `ml_kem768.keygen()`, `oqs.KeyEncapsulation("ML-KEM-768")`, `mlkem.GenerateKey768()`, and `@noble/post-quantum` must be recognised as safe rather than flagged).

---

## 2. Detection Results

Running `npm run eval` on the 44-case corpus produces:

- **True Positives (TP):** `25`
- **False Positives (FP):** `0`
- **False Negatives (FN):** `0`
- **True Negatives (TN):** `19`
- **Precision:** `1.000`
- **Recall:** `1.000`
- **F1 Score:** `1.000`
- **False Positive Rate (FPR):** `0.000`

### Defects Discovered During Evaluation

Building the independent corpus immediately surfaced two genuine static-rule gaps present in v3.1.0, both fixed in v4.0.0:

1. **Python `from Crypto.Cipher import DES, ARC4` idiom:** `py-crypto-cipher` required `Crypto.Cipher.<Alg>.new()` inline, missing direct `<Alg>.new()` invocations after a `from` import. Fixed via `py-crypto-cipher-short`.
2. **Go `rsa.GenerateKey(rand.Reader, bits)` key-size extraction:** `go-rsa-generate` previously omitted `bits` extraction, collapsing `rsa-1024` and `rsa-2048` into generic `rsa` (which prevented accurate evaluation against BSI TR-02102's 3000-bit floor). Fixed by extracting the second integer argument.

---

## 3. Scan Throughput & Memory Benchmark

Evaluated over 5 iterations on the synthetic multi-language estate [`examples/vulnerable-app/`](../examples/vulnerable-app/) (15 scanned files across JS, Python, Go, Java, nginx, sshd, OpenSSL, PEM, and `package-lock.json`, yielding 56 findings):

- **Mean scan latency:** `27.35 ms`
- **Throughput:** `548.45 files/s`
- **Peak process RSS:** `58.58 MB`

Because MOSCA uses single-pass linear regular expressions over comment-stripped buffers with zero external parser/AST dependencies, sub-30 ms cold latency makes pre-commit and CI gating practical without caching daemons.

---

## 4. Stochastic Weibull CRQC & OAT Weight Sensitivity

Evaluated on `examples/vulnerable-app` (`QRI = 23.9/100`, `56` findings, `51` unique migration sites, `27` estimated engineer-days):

### Weibull Threat Model Comparison

| Threat Model | Median CRQC Year | $P(Z \le 2030)$ | $P(Z \le 2033)$ | Mean $P_{\text{HNDL}}$ | Max $P_{\text{HNDL}}$ |
| --- | ---: | ---: | ---: | ---: | ---: |
| `aggressive` | 2032.3 | 22.2% | 57.6% | 82.1% | 99.8% |
| `gri-consensus` | 2037.0 | 5.9% | 20.9% | 43.0% | 88.0% |
| `conservative` | 2041.2 | 2.1% | 8.8% | 22.6% | 63.2% |

### One-at-a-Time ($\pm 20\%$) Risk Weight Perturbation

| Factor | Base Weight | Low Mean Score | Base Mean Score | High Mean Score | Max Swing | Crit/High Count Stable |
| --- | ---: | ---: | ---: | ---: | ---: | :---: |
| `quantum` | 0.40 | 53.0 | 55.4 | 57.4 | 2.4 | Yes |
| `durability` | 0.20 | 56.6 | 55.4 | 54.3 | 1.2 | No |
| `breadth` | 0.15 | 55.9 | 55.4 | 55.0 | 0.5 | Yes |
| `classical` | 0.15 | 55.6 | 55.4 | 55.2 | 0.2 | Yes |
| `surface` | 0.10 | 55.7 | 55.4 | 55.1 | 0.3 | Yes |

The OAT results confirm that **quantum vulnerability ($w_q = 0.40$)** has the largest smooth effect on numeric priority scores ($\pm 2.4$ points), while **data durability ($w_d = 0.20$)** is the decisive boundary factor for items crossing between `medium` and `high`/`critical` bands, consistent with Mosca's inequality.

---

## 5. Threats to Validity

- **Construct validity:** The ground-truth corpus is self-authored (44 cases) rather than sampled from an external CVE/crypto-misuse benchmark; real-world repositories exhibit dynamic dispatch, obfuscated wrappers, and multi-file key builders outside single-file constant propagation.
- **External validity:** Throughput measurements on 15 files exclude OS cold-cache I/O effects on 10,000+ file monorepos, and live endpoint scores reflect public edge terminators rather than internal east-west traffic.
- **Model validity:** Weibull CRQC parameters reflect published expert-elicitation summaries (GRI Quantum Threat Timeline) and are planning priors, not physical forecasts of fault-tolerant qubit scaling.

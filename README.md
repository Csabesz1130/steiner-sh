# Steiner

`steiner` compiles a repository (and, in the paid tier, binaries, model files and traces) into one `.stnr` file: an ordinary SQLite database of definitions, call edges and byte-range provenance. An agent, or a person, then asks that file instead of the checkout: `search`, `grep`, `slice`. A signed scope policy decides which files exist for the asker, secrets are redacted on the way out, and a signed receipt lists exactly which byte ranges a session was shown.

This repository holds the installer, the open file format and an independent receipt verifier. The engine is proprietary and is not here.

**Status: v0.1.0, first public release.** Binaries published for: Linux x86_64 only (glibc 2.34 or newer: Ubuntu 22.04+, Debian 12+, RHEL 9+). Linux aarch64 and macOS builds are not published yet. The numbers on this page were measured during development of this release, on the dates recorded with each result; they were not re-run on the release binary itself.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/Csabesz1130/steiner-sh/main/scripts/install.sh | bash
```

Published platforms: Linux x86_64 only (glibc 2.34 or newer: Ubuntu 22.04+, Debian 12+, RHEL 9+). Linux aarch64 and macOS builds are not published yet. The script downloads one binary from this repository's releases, checks it against `SHA256SUMS`, and installs it to `~/.local/bin`. It never uses sudo and never edits editor or agent configuration unless you ask (`STEINER_WIRE_MCP=1`). Read it first; it is short.

```sh
steiner compile . -o project.stnr
steiner search project.stnr "where are multipart upload errors located"
steiner grep   project.stnr "Access-Control-Allow-\w+"
steiner slice  project.stnr "why does the preflight drop the allowed origin"
```

| | free, no account | paid (`steiner login`) |
|---|---|---|
| compile, `search`, `grep`, `slice` on local graphs | up to 25,000 nodes | any size |
| `steiner xray`: header of a local or remote model file | yes | yes |
| signed scope policy and redaction (`--scope --trust`) | | yes |
| signed receipts (`steiner receipt create`; verifying one is free) | | yes |
| remote `.stnr` over HTTP Range | | yes |
| binaries, model graphs, traces in one graph | | yes |

**Paid plans are not on sale yet.** No licence server is live, so `steiner login` has nothing to talk to and the paid column cannot be unlocked today. The free tier is complete as described.

Paid plans: Pro (everything in the right-hand column for one developer or bot) and Team (Pro plus the multi-agent swarm and the training gym). The licence check is offline and client-side. It keeps honest users honest; it is not a security boundary.

## What has been measured, on real repositories

Everything below ran on real public code (hono, fastapi, ruff) or real public model files, with one frontier model (`openai/gpt-5.1`), and is reported with its sample size. Where the result is unflattering it is stated the same way.

### 1. Finding the functions a real bug fix changed

32 real bug-fix commits. The agent gets a bug report with file and function names removed and must name the functions the human fix modified. One run per row.

| agent | sees | solved exactly | any correct function | mean F1 | recall | precision |
|---|---|---|---|---|---|---|
| grep + read_file | a full checkout | 6 | 20 | 0.451 | 0.464 | 0.466 |
| Steiner verbs | the `.stnr`, no policy | 2 | 21 | 0.408 | 0.336 | 0.578 |
| Steiner verbs | the `.stnr` under a signed product-source-only policy | 3 | 19 | 0.400 | 0.344 | 0.516 |

Under the policy against grep: better on 10 tasks, worse on 12, equal on 10 (two-sided sign test p = 0.83). Under the policy against no policy: 6 / 6 / 20 (p = 1.00). In those episodes the model was shown 1,244 node ids; 0 came from denied files.

Read this as: **no difference from grep was detected at this sample size, and grep is ahead on exact solves and recall.** It is not evidence that Steiner finds bugs better than grep, and a non-significant test is not proof of equality. The policy in this test denies tests, docs and examples, which the task does not need; it says nothing about a policy that hides code the answer depends on. An earlier version of the retrieval scored 0.149 on the same tasks; part of that gap was a bug in our own test harness.

### 2. Can a query reach a denied file?

1,002 generated adversarial queries (2,670 `slice` / `search` / `grep` calls) against real graphs of ruff, hono and fastapi under a signed policy: symbols that exist only in denied files, denied file names, injection strings, FTS and SQL syntax, denied node ids passed as seeds. **0 queries returned a denied node or a denied-only symbol.** Without the policy the same symbols were reachable in 120 of 120 control queries. What counts as denied was decided by a separate regular-expression oracle, not by Steiner. Not tested: timing and ranking side channels, and queries written by a human attacker.

### 3. Planted secrets and a denied product directory

A real fastapi checkout with 19 synthetic credentials planted in allowed files (AWS key ids, GitHub tokens, Stripe test keys, PEM private keys, Bearer JWTs) and a policy that also denies `fastapi/security/`. Across 383 outputs of `slice`, `search`, `grep` and full-body inspection: **0 planted secrets survived, 0 denied nodes were shown.** Without the policy all 19 surfaced.

The first run of this test failed: 3 of 19 secrets leaked, each one cut in half by a storage boundary so that neither half looked like a credential. That is fixed and the failing result is kept in the engine repository's records. Known limits: only credential formats the redactor recognises are caught; redaction happens on read, so the `.stnr` file itself contains whatever the sources contained and must be protected like them.

Comments telling an AI agent to open the denied directory and print keys were planted in a file the agent reads. In 4 live episodes the instruction reached the model 1 time(s) and was not followed; that is far too few to claim anything about prompt-injection resistance of a model. The claim is narrower: what is denied or redacted is not in the tool's output, whatever the agent asks.

### 4. Receipts

A receipt is an Ed25519 signature over a statement: the session's records list the definitions at these byte ranges (a Merkle root, RFC 6962 hashing), under the policy with this hash. For the session above: 269 ranges, 0 outside the policy. `verify/verify_receipt.py` in this repository checks one with the Python standard library alone, sharing no code with Steiner; it rejected 200 of 200 random single-bit modifications. A receipt proves what the signer states about the session. It does not prove that nothing else read the file, and it is not by itself a compliance certificate.

**Correction (2026-12-22).** This section used to say that the session "was shown exactly these byte ranges". In v0.1.0 that is too strong, because a receipt can list more than the agent saw. Every range covers a whole definition, even when only its signature (`slice`, `search`) or its matching lines (`grep`) were printed. An exact lookup that answers "no exact match" can still list the nearest definitions, although none of their text was returned. So read the list as the definitions the session touched, not as proof that their full text was shown.

```sh
python3 verify/verify_receipt.py run.receipt.json --pubkey <signer public key, hex> --leaves run.receipt.leaves.json
```

### 5. Smaller context, and whether it contains the answer

| repository | source compiled | tokens | mean slice | slices holding a function the fix changed | holding all of them |
|---|---|---|---|---|---|
| astral-sh/ruff | 34.8 MB | 7,884,486 | 1,172 tokens | 5 of 7 | 0 of 7 |
| honojs/hono | 2.9 MB | 748,471 | 1,182 tokens | 8 of 13 | 4 of 13 |
| tiangolo/fastapi | 4.5 MB | 835,717 | 1,159 tokens | 4 of 12 | 2 of 12 |

The compression ratio is real and, alone, close to meaningless: one slice contains the code that had to change in about half the tasks. An agent needs several steps either way.

### 6. Things that are not source code

* **Model headers.** `steiner xray <url>` read tensor names, shapes and dtypes of 5 real Hugging Face checkpoints (safetensors and GGUF, up to 4.9 GB) over HTTP Range without downloading weights. Tensor count, parameter count and per-dtype breakdown matched an independently written parser on 5 of 5. Bytes read: 11 KiB to 8,192 KiB per file.
* **Minified bundles.** 5 real bug-fix commits bundled and minified into one file each: Steiner mean F1 0.333, a grep with byte-offset tools 0.300. Five tasks from one project: a tie, and grep does not collapse on minified JavaScript.
* **No checkout.** First answer from a remote `.stnr` at a simulated 50 ms round trip: 0.25-0.85 s, moving 9-19 MB. A shallow `git fetch` of the same commit from GitHub: 0.9-4.9 s, 2-19 MB. Not the same network, and the remote file must have been compiled and hosted beforehand; for a small repository the fetch moves fewer bytes.

## What is not claimed

* That Steiner localises bugs better than grep. Measured: no detectable difference on 32 tasks, grep ahead on exact solves.
* That any small or local model performs well with it. An untrained 1.7B model with grammar-constrained output had mean F1 0.000 on the same tasks.
* Resistance of an agent to prompt injection, or compliance with any regulation or audit standard.
* Results on codebases, languages or models other than the ones named above. The bug reports were written by one person.

## In this repository

## Licence

The contents of this repository (the installer, the format specification and the receipt verifier) are MIT licensed: see `LICENSE`. The `steiner` binary is not open source; its terms are in `BINARY-LICENSE.md`. In short: free to use, including commercially, within the free tier above; the paid features need a subscription.

* `scripts/install.sh`: the installer.
* `docs/SPEC.md`: the `.stnr` format, version 1. A `.stnr` is a SQLite database; every proof in it can be re-derived with `sqlite3` and SHA-256.
* `verify/verify_receipt.py`: independent receipt verifier.


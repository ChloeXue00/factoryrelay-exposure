# Builder validation

`python3 -m py_compile stage-1/server.py` passed.

Local specification smoke passed health/reset/releases/advisory/scan/exposure/risk/plan/nonmutation/export/import. No supplied tests were read.

Official isolated command (from kit directory):

```sh
.venv/bin/python -m harness run --track exposure --repo "/Users/xuegao/Documents/ChatGPT/Project N7/hackathons/dark-factory-factoryrelay/result" --stage 1 --mode isolated --out "/Users/xuegao/Documents/ChatGPT/Project N7/hackathons/dark-factory-factoryrelay/result/check-builder-03"
```

Blocked before service build: Docker Hub python:3.12-slim authorization deadline exceeded. Earlier attempt hit sandbox Docker activity write permissions. No official API pass claimed. Concurrency, abrupt restart durability, volume latency and full contract remain for independent verification.

Implementation uses a serialized request lock and synchronous SQLite transaction before responses. Planner ranks package upgrade candidates by total currently closed weighted exposure, choosing the oldest version on equal benefit.

## Zero-weight closure correction

Planner eligibility now requires at least one closed exposure, independently of its weight; weighted benefit remains the ranking criterion.

Reproduce from result: `python3 stage-1/check_planner.py`. Passed zero and positive severity, zero slots, closed maintenance window, no fixing release, and scan nonmutation. `python3 -m py_compile stage-1/server.py` also passed. Independent verifier owns the official isolated harness retry; no duplicate harness run was started for this correction.

## Exposure ordering correction

Exposure response sorting now uses `(deployment_id, advisory_id)` tuples, matching the existing cursor comparison. Package lists already sort package strings directly; plan ties already compare deployment/package as separate tuple fields.

`python3 stage-1/check_pagination.py` passed: verifier reproduction logic copied to builder-owned paths, then extended to traverse every page across d, d-, d., d0, d:, d_. No omissions or duplicates; severity-zero planning remains valid. Evidence: stage-1/builder-pagination-evidence.json. Original verifier files were preserved. Planner regression and compilation passed again. Official isolated harness remains verifier-owned.

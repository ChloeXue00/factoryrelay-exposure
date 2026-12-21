# Builder validation

`python3 -m py_compile stage-1/server.py` passed.

Local specification smoke passed health/reset/releases/advisory/scan/exposure/risk/plan/nonmutation/export/import. No supplied tests were read.

Official isolated command (from kit directory):

```sh
.venv/bin/python -m harness run --track exposure --repo "/Users/xuegao/Documents/ChatGPT/Project N7/hackathons/dark-factory-factoryrelay/result" --stage 1 --mode isolated --out "/Users/xuegao/Documents/ChatGPT/Project N7/hackathons/dark-factory-factoryrelay/result/check-builder-03"
```

Blocked before service build: Docker Hub python:3.12-slim authorization deadline exceeded. Earlier attempt hit sandbox Docker activity write permissions. No official API pass claimed. Concurrency, abrupt restart durability, volume latency and full contract remain for independent verification.

Implementation uses a serialized request lock and synchronous SQLite transaction before responses. Planner ranks package upgrade candidates by total currently closed weighted exposure, choosing the oldest version on equal benefit.

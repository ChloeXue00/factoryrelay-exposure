# FactoryRelay

FactoryRelay ran Exposure Stage 1 in a fresh BAND Desktop room with three owned Codex seats using gpt-6.1-sol. Restore the three seats from the files in `mandates/`, give each seat the result checkout as its workspace, and add them to one room before dispatching the stage.

The coordinator assigns implementation and independent verification. The implementer commits a revision and hands it to the verifier with the complete specification. The verifier checks that exact revision and returns reproducible findings. Each seat ends its turn after sending a handoff so the next room message can trigger the next action.

## Review and recovery

The first implementation passed all eight published Stage 1 checks in a host HTTP run. The verifier independently reproduced an omission that those checks missed. The planner dropped upgrades that closed an exposure with severity zero. The builder separated eligibility from the computed risk weight in commit `a54a9b6` and added a focused regression covering capacity, maintenance windows, fixing releases, and scan-state preservation. The regression passed from a separate checkout.

Initial isolated checks failed before the service could build because Docker Hub timed out when authorizing the base-image pull. The required image was later downloaded. The verifier then found that prefix-related deployment IDs could sort incorrectly across pages. The builder fixed tuple ordering in `e5c47aa`. The verifier independently rechecked both fixes and the eight shipped Stage 1 checks passed in a clean isolated run on that revision. Hidden tests were unavailable.

## Run and resource evidence

The official room is **FactoryRelay - Exposure official Stage 1**. The initial task was dispatched at 05:55:57 UTC, the first implementation handoff arrived at 06:02:57 UTC and the revision handoff arrived at 06:07:04 UTC on 21 December 2026. The subscription did not provide an itemized monetary charge for the run. The room records the independent PASS at 06:18:53 UTC. The three-seat token totals are in `usage.json`.

[Dark Factory participant guide](https://github.com/band-ai/starfield-buildathon-2026/blob/main/docs/participant-guide.md)

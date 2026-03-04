# Testing Guide

JProxy uses Maven test groups to keep default runs fast while still supporting
full system and performance coverage when needed.

## Profiles

| Command | What it runs | Typical use |
| --- | --- | --- |
| `mvn test` | Fast lane only (unit/component). Excludes `e2e` and `perf`. | Local dev loop, pre-commit checks. |
| `mvn test -Pfast-tests` | Same as default fast lane, explicitly selected. | CI or scripts where explicit profile selection is preferred. |
| `mvn test -Pe2e-tests` | End-to-end tests only. | System behavior checks and integration debugging. |
| `mvn test -Pperf-tests` | Performance/stress tests only. | Throughput and latency validation. |
| `mvn test -Pall-tests` | Full suite: fast + e2e + perf. | Release validation and full confidence run. |

## Recommended CI split

1. Run `mvn test` on every push/PR for fast feedback.
2. Run `mvn test -Pe2e-tests` and `mvn test -Pperf-tests` on slower or scheduled lanes.
3. Run `mvn test -Pall-tests` before release candidates when a single full-gate command is desired.

## Notes

- If your environment uses a custom local repository path, pass
  `-Dmaven.repo.local=<path>` to each command.
- `target/` is Maven output and can be cleaned with `mvn clean`.

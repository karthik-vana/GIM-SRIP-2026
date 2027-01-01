# BSAAP data dictionary

All traffic is synthetic. Files without the repeat prefix contain the primary run. The repeat folder contains additional measurements on the same machine. The local and delayed-status studies used separate sessions. Do not join them on row number. The local chain receipt is a separate functional test.

## Immediate visibility and performance

- latency.csv contains milliseconds for each of six stages and the measured handshake and full-session spans. Each row is one fresh session. There are 300 rows after warm-up.
- load.csv contains 20 blocks, each with 1, 4, 16 and 64 concurrent sessions. Throughput is 1,000 times the number of pairs divided by elapsed milliseconds.
- overhead.csv contains 60 paired blocks. Each measurement covers 32 valid frames. The difference is each policy's mean time per frame minus the same block's handshake-only mean, in microseconds.
- revocation.csv contains 384 fresh queues. Snapshot means checking at the handshake. Entry and release check each request before and after decryption, respectively. Queued means the authority changed before the first open. Pending means the first open had suspended on decryption. The sum of delivered, denied and unattempted equals queue length.
- environment.json records the execution context and hashes of measured sources. summary.json uses nearest-rank quantiles, with rank rounded up. The first run supplies the public performance plots.

## Delayed or missing status

Each propagation.csv contains 480 sessions with one frame each. Each combination of policy, status, delay and target appears ten times. The child status process and the agent process share one host clock. The intervention changes sender status only. The controller uses the commit notification for timing. The release decision uses verified status.

| Column | Meaning |
|---|---|
| repeat | Trial index from 0 through 9 within a condition |
| policy | cached keeps the last verified statement, bounded requires age below 30,000 microseconds |
| truth | active or revoked at the authority |
| lag_ms | Minimum age before forwarding each new update, or −1 for an outage after the grant |
| target_ms | Target receive time after the authority decision |
| check_us | Actual release check, in microseconds relative to that decision |
| first_update_us | Time of the first verified post-decision update, blank if none by the check |
| version | Version used for the check, zero for the initial active grant |
| issued_us | Signed issue time of that version relative to the decision |
| applied_us | Time that verified version became current relative to the decision |
| outcome | delivered, revoked or expired |

A negative time precedes the decision. Update age equals check_us minus issued_us. A late delivery has revoked truth and a delivered outcome. A withheld valid request has active truth and expired status. Report each against its own denominator of 30 per delay and policy or 120 across the four conditions.

Each propagation-run.json contains acquisition times, software, source fingerprints and the CSV checksum. The single propagation-summary.json contains both runs in order. Its replay array recalculates the decision at 16 alternative limits using fixed snapshots from both policies, 240 messages per true status in each run. These are calculations on existing observations. They do not add trials.

## Verification

Use sha256sum -c SHA256SUMS in the extracted data ZIP. This detects changes relative to the manifest. It does not authenticate the source. The CSV files record observations, not the individual signed notices or private keys. The benchmark verifies signatures during execution. The independent checker validates consistency afterward. See https://github.com/karthik-vana/GIM-SRIP-2026 for code, tests, the manuscript and instructions to repeat the measurements.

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

Use sha256sum -c SHA256SUMS in the extracted data ZIP. This detects changes relative to the manifest. It does not authenticate the source. The original three-target CSVs contain observations. No private keys are included. The benchmark verifies signatures during execution. The independent checker validates consistency afterward. See https://github.com/karthik-vana/GIM-SRIP-2026 for code, tests, the manuscript and instructions to repeat the measurements.


## Separate reproduction and follow-up

The release-check directory contains the previously archived 480-session software reproduction. Its times, outcomes and source hashes are checked separately from the original comparison. It is excluded from the two-run replay.

The age directory records a prospective follow-up with more arrival times. AGE-STUDY.md gives the design and endpoints. The two manifest files age-1729.json and age-2027.json describe runs A and B and identify the signing keys, datasets, program sources, seeds and plan by digest. The compressed JSON Lines files have one session per line in execution order. Each includes a signed status notice and signed local journal checkpoint. Fields under trial record the experimental assignment. The origin and at fields use host monotonic microseconds. The first field is null if no post-decision statement was visible. The signature covers session, serial, version, issue time and revoked flag under a protocol label. Application and observation times are controller measurements.

The independent reader derives observations.csv from these records. Its columns include seed, target_ms, lag_ms, revoked (true state, 1 for revoked), limit_ms, check_us (relative to the decision), age_us (check minus signed issue time), version, observed_revoked (the verified local flag) and outcome. Rows are ordered by run and then actual trial order. No rows are dropped. The per-run summary matrix contains one row per condition in the order 0, 20, 50, outage and total. Its columns count revoked deliveries at 30 and 35 ms, then valid denials at 30 and 35 ms. Each total is out of 320, each condition out of 80. The band field counts locally active statements aged 30 to under 35 ms for revoked and valid senders respectively, pooling both arms. Each of those counts is out of 640. Slippage is the median and 95th percentile delay beyond the target in milliseconds.

From the repository root, run python scripts/check_age.py to verify both follow-up runs and the three-target release check. To acquire new data separately, create an empty folder called fresh-age. Run node scripts/age-study.ts fresh-age then python scripts/check_age.py --folder fresh-age --write. These commands use Node 24, Linux, Python 3.12 and the packages in paper/requirements.txt. Preserve the old files for comparison.

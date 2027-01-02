# Verification report

Manuscript and release checks updated 2 January 2027 UTC. Earlier local hardware and test records are retained below. The [environment record](public/evidence/environment.json) identifies the source files by SHA-256. The [reproduction guide](README.md#reproduce-the-study) separates rechecking the fixed sample from collecting a new one.

## Local acceptance checks

| Check | Observed result |
|---|---|
| Original Python suite, ee0952b | 30 passed. Historical comparison only. |
| Node test runner | 29 passed. Includes wrong credentials and signing keys, request binding, nonce reuse, sequencing, altered frames, size limits, expiration, closure, both peers' revocation, signed-log consistency, status binding, expiry, asynchronous ordering and receipt handling. |
| TypeScript and Vite | Production build succeeded. Only static output is required. |
| npm audit | No advisories reported at the time checked. This covers known dependency advisories only. |
| Browser suite | 15 passed, five tests per engine. Chromium 161.0.8219.4, Firefox 162.0.1 and WebKit 27.2 through Playwright on Linux. |
| Responsive layout | Document width, open data links and agent label checked at 320, 375, 430, 768, 820, 1024, 1280, 1536 and 1920 CSS pixels. |
| Accessibility | No axe violations with WCAG 2 A/AA, 2.1 A/AA and 2.2 AA tags with session evidence, saved audit, slider and data links expanded in the three engines. Keyboard stage selection, Escape and reduced motion tested. No physical-device, assistive technology or WCAG conformance certification. |
| Audit and local blockchain | A pending receipt initially caused an early read. After bounded polling was added, 12 consecutive fresh Anvil transactions passed with separately checked receipts. Python rechecked the hash chain, raw ECDSA signature, transaction input and receipt fields in the [fixture](public/evidence/anchor.json). |
| Evidence alignment | Python independently checked source hashes, all summary quantiles, factorial coverage, decision counts and row-level span identities. The figure builder derives vector graphics and tables from the checked inputs. |
| Manuscript | Fifteen pages rendered and inspected. Clean compilation of the 13-file ZIP produced the same extracted text as the downloadable PDF. No unresolved references or overfull boxes in the final build. References checked against original RFCs, W3C, A2A, NIST, NDSS, Crossref, USENIX and arXiv records. All 21 entries are cited. All six figures and five tables have matching in-text references. |
| Saved audits | Every engine accepted the signed export for its own session. The UI rejected a changed journal, invalid JSON, oversized input and a prior run's journal. |
| Status and replay | Python checked the source and CSV hashes for each run, reconstructed 960 observed decisions, checked the factorial grid and independently counted both errors at 16 replay limits per run. Browser tests exercise both runs, all filters and all slider steps. |
| Follow-up records | Python verified 2,560 distinct sessions and their status and journal signatures, source hashes, schedule, timestamps and decisions. A separate 480-session release check was retained. |
| Downloads | All three engines compared PDF, source and data ZIP downloads with the local files. Individual data links were checked against all 17 linked text files. The complete ZIP also contains the follow-up traces, separate release check, Anvil receipt, plan, dictionary and checksums. |

## Production verification

[The public site](https://bsaap-gim.vercel.app/) uses the Vercel Hobby plan with Git integration on main. [Workflow history](https://github.com/karthik-vana/GIM-SRIP-2026/actions/workflows/check.yml) reports CI separately for each commit. A deployment may finish before CI.

For an exact release check, run `npm run build` on the deployed revision, then `python scripts/check_site.py`. It compares every local output file with the corresponding HTTPS response and checks framing and content-type protections. Run `SITE_URL=https://bsaap-gim.vercel.app/ npx playwright test --project=chromium` to exercise the hosted UI and its downloads.

## Measurement register

| Workload | Recorded sample | Main observation |
|---|---:|---|
| [Serial latency](public/evidence/latency.csv) | 300 sessions after 20 warm-ups | Stages 2–4 median 4.296 ms, p95 8.692 ms. Full session median 6.949 ms, p95 13.102 ms. |
| [Overlapping work](public/evidence/load.csv) | 80 batches, 1,700 full sessions | Median throughput at 1, 4, 16 and 64 pairs was 114.655, 247.127, 303.606 and 291.334 sessions/s. At 64 pairs p95 batch time was 622.428 ms. |
| [Revocation](public/evidence/revocation.csv) | 384 sessions, 1,728 queued requests | Delivered after revocation by policy across both schedules were 576 for handshake, 64 for entry and 0 for release. Each had 576 messages queued. |
| [Normal receive path](public/evidence/overhead.csv) | 60 complete blocks of three policies × 32 messages | Median paired release minus handshake difference was +0.482 microseconds per message. The middle half ranged from −70.604 to +46.130. No reliable speed claim follows. |
| [Same-host repeat](public/evidence/repeat) | Separate clean checkout of the local experiment | Identical delivery outcomes. Median handshake 5.032 ms and full session 7.965 ms. Median throughput at 16 and 64 pairs was 158.876 and 159.205 sessions/s. Load rankings varied. |
| [Delayed status](public/evidence/propagation.csv) and [repeat](public/evidence/repeat/propagation.csv) | 480 fresh single-message sessions per run | Of 120 revoked per policy, cached status delivered 60 and the 30 ms limit delivered 30 in both runs. Of 120 active, cached withheld none while expiry withheld 51 and 50. |
| [Exploratory replay](public/evidence/propagation-summary.json) | 240 active and 240 revoked per run, pooling both arms | With time held fixed, a 30 to 35 ms change left late deliveries at 60 per run. False denials fell from 98 to 80 and 102 to 80. The replay used existing observations. |
| [Separate release check](public/evidence/release-check) | 480 fresh sessions on the original timing grid | Late counts were 60 and 29, valid requests withheld were 0 and 54, per 120 attempts for cached and bounded status respectively. |
| [Follow-up](public/evidence/age/observations.csv) | Two runs of 1,280 sessions with 80 targets | Increasing the limit from 30 to 35 ms changed late deliveries from 78 to 88 and 76 to 86. Valid denials fell from 112 to 93 and 109 to 95. Each count is out of 320. |
| [Snapshot comparison](public/evidence/age/summary.json) | Pooling both limits gives 640 per state per run | In the interval from 30 ms inclusive to 35 ms exclusive, locally active status occurred in 19 and 20 revoked cases and 34 and 30 valid cases. These are recalculations at fixed times. |

The repeat is a second run on the same host. The status studies put only the signing authority in another process. The operator-to-receiver lag was controlled and both clocks shared a monotonic source. Status signatures were verified during execution. The original three-target CSVs contain timings and outcomes only. The follow-up [archives](public/evidence/age) also preserve the selected signed updates and journal checkpoints. Their keys permit consistency checks. They cannot certify the controller’s clock or the truth of its inputs. The [dictionary](docs/DATA.md) defines the columns and denominators.

Timings include host scheduling and allocation. Warm-ups are excluded. All message payloads were synthetic. Each concurrent pair has its own directory in the same Node process. Measurements exclude network transport, language model inference, independent hosts, public blockchain and persistence. The order experiment measures return from a trusted receive routine. Downstream actions remain outside its scope. No independent penetration test, formal verification or field trial was conducted.

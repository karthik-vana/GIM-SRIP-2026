# Verification report

Checked 1 January 2027 UTC. The [environment record](public/evidence/environment.json) identifies the source files by SHA-256. The [reproduction guide](README.md#reproduce-the-study) separates rechecking the fixed sample from collecting a new one.

## Local acceptance checks

| Check | Observed result |
|---|---|
| Original Python suite, ee0952b | 30 passed. Historical comparison only. |
| Node test runner | 20 passed. Includes wrong credentials and signing keys, request binding, nonce reuse, sequencing, altered frames, size limits, expiration, closure, both peers' revocation and signed-log consistency. |
| TypeScript and Vite | Production build succeeded. Only static output is required. |
| npm audit | No advisories reported at the time checked. This covers known dependency advisories only. |
| Browser suite | 9 passed, three tests per engine. Chromium 161.0.8219.4, Firefox 162.0.1 and WebKit 27.2 through Playwright on Linux. |
| Responsive layout | Document width and agent label checked at 320, 375, 430, 768, 820, 1024, 1280, 1536 and 1920 CSS pixels. |
| Accessibility | No axe violations with WCAG 2 A/AA, 2.1 A/AA and 2.2 AA tags in the open results state in the three engines. Keyboard stage selection, Escape and reduced motion tested. No physical-device, assistive technology or WCAG conformance certification. |
| Audit and local blockchain | A fresh Anvil transaction succeeded in block 1. Python rechecked the hash chain, raw ECDSA signature, transaction input and receipt fields in the [fixture](public/evidence/anchor.json). |
| Evidence alignment | Python independently checked source hashes, all summary quantiles, factorial coverage, decision counts and row-level span identities. The figure builder derives vector graphics and tables from the checked inputs. |
| Manuscript | Nine pages rendered and inspected. No unresolved references or overfull boxes in the final build. References checked against original RFCs, W3C, A2A, NIST, NDSS and arXiv records. |

## Production verification

[The public site](https://bsaap-gim.vercel.app/) runs on the Vercel Hobby plan. Its Git integration automatically rebuilt main after the CI commit. A local comparison of 18 deployed files against the production build found exact byte matches, including the manuscript, evidence, JavaScript and fonts. Frame restrictions and content-type protection were present. Three additional Chromium tests passed against the public origin, including signed export verification and a byte comparison of the PDF downloaded through the interface. GitHub Actions independently [passed the project checks](https://github.com/karthik-vana/GIM-SRIP-2026/actions/runs/53135768856). [Current workflow history](https://github.com/karthik-vana/GIM-SRIP-2026/actions/workflows/check.yml) tracks later commits.

## Measurement register

| Workload | Recorded sample | Main observation |
|---|---:|---|
| [Serial latency](public/evidence/latency.csv) | 300 sessions after 20 warm-ups | Stages 2–4 median 4.296 ms, p95 8.692 ms. Full session median 6.949 ms, p95 13.102 ms. |
| [Overlapping work](public/evidence/load.csv) | 80 batches, 1,700 full sessions | Median throughput at 1, 4, 16 and 64 pairs was 114.655, 247.127, 303.606 and 291.334 sessions/s. At 64 pairs p95 batch time was 622.428 ms. |
| [Revocation](public/evidence/revocation.csv) | 384 sessions, 1,728 queued requests | Delivered after revocation by policy across both schedules were 576 for handshake, 64 for entry and 0 for release. Each had 576 messages queued. |
| [Normal receive path](public/evidence/overhead.csv) | 60 complete blocks of three policies × 32 messages | Median paired release minus handshake difference was +0.482 microseconds per message. The middle half ranged from −70.604 to +46.130. No reliable speed claim follows. |

Timings include host scheduling and allocation. Warm-ups are excluded. All message payloads were synthetic. Each concurrent pair has its own directory in the same Node process. Measurements exclude network, real agent inference, external issuer, public blockchain, distributed revocation and persistence. The order experiment measures return from a trusted receive routine, not downstream use. No independent penetration test, formal verification or field trial was conducted.

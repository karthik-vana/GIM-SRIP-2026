# BSAAP

**Blockchain-Integrated Secure Agent-to-Agent Authentication Protocol**

[Open the live demo](https://bsaap-gim.vercel.app/#demo) · [Read the paper](public/BSAAP.pdf) · [LaTeX and figures](https://bsaap-gim.vercel.app/BSAAP-LaTeX.zip) · [Download data](https://bsaap-gim.vercel.app/BSAAP-data.zip) · [Data dictionary](docs/DATA.md) · [Verification](VERIFICATION.md) · [Research history](SRIP_2026_Report.md) · [Publication guidance](PUBLICATION.md)

![BSAAP home page with a lunar illustration and a six-stage protocol selector](docs/overview.png)

## What happens to a message when permission changes in transit?

Two local software agents authenticate, agree on a key for each direction and exchange a synthetic telemetry request. Try a permitted read, an unauthorized write or revocation before or during decryption. Each run generates fresh keys and a downloadable signed journal. Use **Verify a saved audit** in the same tab before starting another run. It checks the signed journal against the key and final hash retained for this exchange. The lunar scene illustrates the exchange. The session trace comes from Web Crypto.

The first experiment changes only the timing of the receiver's status check. In the pending schedule the directory revokes one credential after decryption is invoked and before its continuation runs. An entry check delivered one message per queue. A check immediately before release delivered none under this schedule. This experiment does not measure field outcomes or revocation propagation across machines.

| Controlled schedule | Handshake only | At receive entry | Before release |
|---|---:|---:|---:|
| Before first receive | 288 / 288 | 0 / 288 | 0 / 288 |
| While first receive is pending | 288 / 288 | 64 / 288 | 0 / 288 |

Cells count **messages delivered after revocation / queued messages**. Each cell represents 64 queues. Processing stops on denial. See [individual runs](public/evidence/revocation.csv) for the number actually attempted.

## What if the receiver hears too late?

[Explore delayed updates](https://bsaap-gim.vercel.app/#propagation) · [Raw observations](public/evidence/propagation.csv) · [Repeat](public/evidence/repeat/propagation.csv)

A second experiment kept the check at release. We moved the status authority into another process on the same host. Each run tested 480 separate one-message sessions. Delay and outage are controlled conditions. The signatures, interprocess messages, encryption and release decisions execute in the test.

| Measured receiver policy | Revoked requests delivered, first / repeat | Valid requests withheld, first / repeat |
|---|---:|---:|
| Retain the last verified status | 60 / 60 | 0 / 0 |
| Require age below 30 ms | 30 / 30 | 51 / 50 |

Each count is out of 120 attempts for that policy and true state in that run. With 20 ms of added delay, both policies delivered ten revoked requests each. Only the age limit withheld valid traffic in that condition. The slider separately recomputes decisions at other limits using both arms and the same observed times. These calculations use 240 messages per state per run. The experiment does not establish a generally safe age limit.

## What did the replay miss?

The three-target replay showed fewer valid denials at 35 ms without any extra late deliveries. No revoked request with a locally active grant had an observed grant age from 30 ms up to, but excluding, 35 ms. We then enforced both cutoffs in 2,560 new sessions with receive targets from 1 through 80 ms.

| Follow-up | Revoked requests delivered at 30 / 35 ms | Valid requests withheld at 30 / 35 ms |
|---|---:|---:|
| A | 78 / 88 | 112 / 93 |
| B | 76 / 86 | 109 / 95 |

Every count has a denominator of 320 per state, cutoff and run. The longer window admitted ten more revoked requests in each run. The experiment weights all targets and delays equally on one host. These counts cannot predict field rates.

[Design record](docs/AGE-STUDY.md) · [Session records](public/evidence/age) · [Derived observations](public/evidence/age/observations.csv) · [Independent reader](scripts/check_age.py)

## Run locally

Use Node 24 and npm. The web app needs HTTPS or localhost. It needs no accounts, wallets, secrets, database, model or external APIs.

```sh
npm ci
npm test
npm run build
npm run dev
```

Open [localhost on port 3000](http://localhost:3000). Use synthetic input only. The page does not send typed messages to a server.

## Follow an exchange

```mermaid
sequenceDiagram
    participant I as Local issuer
    participant A as Orbiter
    participant B as Station
    participant J as Journal
    I->>A: 1. Signed identity and scope
    I->>B: 1. Signed identity and scope
    A->>B: 2. Signed request with peer, scope and agreement key
    B->>A: 3. Signed challenge and agreement key
    A->>B: 3. Signed transcript response
    A<<->>B: 4. Independent derivation and key confirmation
    A->>B: 5. Authenticated ciphertext
    B->>I: Recheck both serials at release
    I-->>B: Active or revoked
    B->>J: 6. Close and sign a checkpoint
```

| Component | What runs | Boundary |
|---|---|---|
| [Directory and channel](src/protocol.ts) | Scoped issuer credentials, challenge and response, directional encryption, replay tracking, expiration and revocation | One trusted process and in-memory directory per example |
| [Cryptography](src/crypto.ts) | Web Crypto ECDSA and ECDH on P-256, HKDF-SHA-256, AES-256-GCM | No external identity proofing, hardware keys or guaranteed memory erasure |
| [Journal](src/audit.ts) | Linear SHA-256 links and signed count and head | Independent trust requires an external key and checkpoint |
| [Signed status](src/status.ts) | Checks sender, session, decision, version and issue time before accepting an update | Two-process CLI experiment on one monotonic clock, synthetic lag and outage |
| [Ledger adapter](scripts/anchor.ts) | Local Ethereum transaction and mined input readback | Optional CLI, temporary Anvil node, no public ledger or smart-contract revocation |
| [Demo](src/demo.ts) | Actual cryptography for scripted agents | No LLM, real satellite, network peers or physical actions |

## Reproduce the study

For the included evidence, use Python 3.12 with the packages in [paper/requirements.txt](paper/requirements.txt). The PDF builds from the included figure files with pdfLaTeX, TikZ, booktabs, titlesec, caption, mathptmx and microtype.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r paper/requirements.txt
npm run evidence
.venv/bin/python scripts/verify.py
.venv/bin/python scripts/check_propagation.py
.venv/bin/python scripts/check_age.py
.venv/bin/python scripts/data_archive.py
.venv/bin/python scripts/paper.py --compile
.venv/bin/python scripts/figures.py
latexmk -pdf -halt-on-error BSAAP_Paper.tex
npx playwright install --with-deps chromium firefox webkit
npm run e2e
```

The clean rebuild check requires latexmk and the Poppler utility pdftotext. It extracts the source archive in a temporary directory and compares all 15 pages of text with the served PDF. The figure builder checks every summary in Python before producing vector charts and tables.

To collect another 480 observations **without replacing any files**, create an empty directory, then run `npm run propagation -- DIRECTORY` followed by `python3 scripts/check_propagation.py DIRECTORY`. Each run uses fresh keys. The control schedule uses a fixed shuffle. Clock measurements vary with host contention.

To collect the two 80-target sweeps separately on Linux, create an empty directory and use `node scripts/age-study.ts DIRECTORY` followed by `.venv/bin/python scripts/check_age.py --folder DIRECTORY --write`. The reader also checks the archived [release check](public/evidence/release-check) separately. The original plan, acquisition program and signed session records stay together in the research repository.

To replace the first two experiments and their repeats, work in a disposable checkout. The following commands **overwrite the evidence**. Inspect the updated results before interpreting them or updating the narrative. A rerun cannot automatically validate the original conclusions.

```sh
first_run=$(mktemp -d)
npm run bench
npm run evidence
for file in latency.csv load.csv revocation.csv overhead.csv environment.json summary.json
do
  cp "public/evidence/$file" "$first_run/"
done
npm run bench
npm run evidence
for file in latency.csv load.csv revocation.csv overhead.csv environment.json summary.json
do
  cp "public/evidence/$file" public/evidence/repeat/
  cp "$first_run/$file" public/evidence/
done
npm run propagation
npm run propagation -- public/evidence/repeat
npm run evidence
.venv/bin/python scripts/figures.py
latexmk -pdf -halt-on-error BSAAP_Paper.tex
cp BSAAP_Paper.pdf public/BSAAP.pdf
.venv/bin/python scripts/paper.py --pack --compile
.venv/bin/python scripts/data_archive.py --pack
npm run build
```

Run `npm run anchor` for a fresh synthetic test or `npm run anchor -- /path/to/bsaap-audit.json` to anchor a downloaded journal locally. The command starts a loopback-only development chain, writes `anchor.json` and stops the node. Verify the recorded commitment with `.venv/bin/python scripts/verify.py anchor.json`. To check an exported journal against independently retained values use `.venv/bin/python scripts/verify.py JOURNAL_FILE PUBLIC_KEY_HEX HEAD_HEX`. A key obtained only from the same file establishes consistency, not identity.

## Deployment and checks

[Live site](https://bsaap-gim.vercel.app/) · [GitHub Actions](https://github.com/karthik-vana/GIM-SRIP-2026/actions/workflows/check.yml)

Vercel builds main on the Hobby plan. The build runs the unit suite, regenerates the summary after checking measured source hashes, type-checks the project and publishes only dist. GitHub Actions runs a separate verification suite including fresh local anchoring, a second implementation of the evidence checks and browser tests. Those checks run in parallel with hosting. Test proposed changes on a branch before merging. After a deployment finishes, compare a clean local build using `python3 scripts/check_site.py` and exercise the hosted interface using `SITE_URL=https://bsaap-gim.vercel.app/ npx playwright test --project=chromium`.

## Scope and credits

Karthik Vana, the corresponding author, is pursuing an M.Tech in Computer Science and Engineering (AI & ML) at Avanthi Institute of Engineering & Technology (JNTU-GV), Vizianagaram, Andhra Pradesh, India. Co-author Anup Kumar Maurya of the Goa Institute of Management, Sanquelim, Goa, India, guided the project, which began during SRIP 2026. The earlier submission was withdrawn. The revised manuscript is unpublished. AI assistance is described in the methods section. Cite as an unpublished manuscript or software revision with the commit ID.

The original Python implementation remains in [legacy](legacy) for historical review. Keep it offline. Version 2 replaces its API with a static Vite application and portable protocol library. See [security boundaries](SECURITY.md).

Lunar rendering uses the [NASA Scientific Visualization Studio CGI Moon Kit](https://science.nasa.gov/svs/cgi-moon-kit/) by Ernie Wright, with LRO LOLA elevation and LROC WAC color data. The site projects an inclined orbit around a pre-rendered relief sphere. Motion can be paused. Fonts and interface icon notices are in [public/licenses](public/licenses). The GitHub mark identifies the repository host. No institutional endorsement is implied.

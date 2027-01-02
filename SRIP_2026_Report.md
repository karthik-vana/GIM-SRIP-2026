# BSAAP research review and revision record

## Research question

Can an agent with a valid session continue to deliver pending messages after a permission change? The proposal asked for identity, authority and trust before delegation. A signature can establish possession of a key under an issuer policy. It cannot establish whether an agent's decisions are trustworthy. We measure how many messages the receiver delivers after revocation, first with immediate visibility and then with a delayed status feed. A valid-traffic control measures how many legitimate requests the receiver withholds.

## Source review

Reviewed the nine-page summer proposal, the 17-page BSAAP manuscript and the nine items in the supplied research folder. Repository baseline [ee0952b](https://github.com/karthik-vana/GIM-SRIP-2026/tree/ee0952b853c861f8506c20e577c0629550d83920) includes the original report, source and LaTeX. Historical files are retained in Git. Only the original implementation and tests are carried in the offline legacy directory.

| Baseline observation | Decision in version 2 |
|---|---|
| Proposal describes five protocol stages and accountability. The paper introduces audit as stage six. | Number closure and checkpoint verification as stage six in all views. |
| README stated submission and cited a journal publication. The author confirmed withdrawal. | Describe this revision as unpublished. No reviewer acknowledgements or journal metadata. |
| Paper and README listed 31 tests. A clean run collected and passed 30. No raw samples or complete formal tool artifacts accompanied the old results. | Retire the 1.118 ms, 9.4-fold OAuth comparison, 100% detection, proof and tool-verdict claims. The new study uses paired implementation baselines. |
| The legacy API accepted enrollment choices and used shared mutable agent state. Its request, challenge and session creation did not share one verified transcript. | Trusted fixture chooses scope. Both signatures bind the request, peer claims, agreement keys and challenge. There is one handshake path with confirmation in both directions. |
| A message endpoint reported verification after encryption alone. The receive path had no matching active-session revocation decision. | Deliver only after receiver authentication and status checks. Denied operations have separate outcomes. |
| The Fabric stub is a dictionary. Its predecessor links form a linear hash chain. The cleanup helper discards a local reference. | Name the structures accurately. Export signed checkpoints and test a separate local EVM transaction. Do not claim secure memory erasure, Merkle proofs, Fabric or consensus. |
| No verified project license file accompanied the license badge. | Omit an unsupported project license claim. Confirm rights before granting a software license. |

## Prior work and design choices

| Supplied reference | Relevance and boundary |
|---|---|
| [AgentDID](https://arxiv.org/abs/2604.25189) | Dynamic state at interaction time motivates distinguishing identity from current authority. Our local issuer is centralized. |
| [Agentic JWT](https://arxiv.org/abs/2509.13597) | Action and workflow binding inform the scoped request. We do not verify human intent. |
| [Binding Agent ID](https://arxiv.org/abs/2512.17538) | Operator accountability and code provenance require more than signing keys. |
| [Zero-trust identity](https://arxiv.org/abs/2505.19301) | Fine-grained controls motivate checking the operation and status independently. |
| [SUDP](https://arxiv.org/abs/2604.24920) | Distinguishes exercising authority from giving an agent reusable credentials. Secret brokerage is outside this study. |
| [Governing Dynamic Capabilities](https://arxiv.org/abs/2603.14332) | Changing tools and configuration need their own integrity checks. The demo binds a single fixed capability. |
| [SAGA](https://doi.org/10.14722/ndss.2026.230869) | Provider-managed agent lifecycle and revocation inform the control model. This study isolates the asynchronous receiver. |
| Comparative Verification and Discovery Report | Secondary lead list. Assertions were excluded unless checked against primary material. |
| [South and colleagues](https://arxiv.org/abs/2501.09674) | Authenticated delegation is a separate requirement from direct peer authentication. |

The [A2A specification](https://a2a-protocol.org/v1.0.0/specification/) leaves the authorization decision to the server. [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662) discusses freshness versus caching. [RFC 10092](https://www.rfc-editor.org/rfc/rfc10092) covers cross-domain identity and authorization chaining. [NIST's agent standards initiative](https://www.nist.gov/caisi/ai-agent-standards-initiative) identifies infrastructure for agent identity as an active concern. This is a selective review. It does not establish priority for revocation or the individual primitives.

## Contribution and limits

The artifact puts the receiver's last authorization check under experimental control. It holds the cryptographic path constant and records queue length, visibility order, credential role and the fate of remaining messages. See [results](VERIFICATION.md) and [paper](public/BSAAP.pdf). A clinic, sensor operator or emergency dispatcher might benefit from preventing delayed requests. None participated in this study. Actual harm reduction, speed at scale and interoperability would require independent deployments and field evidence.

## Delayed status and the cost of withholding

The follow-up separates the operator event from local visibility. A child process signs active or revoked status. With delivery delayed by 0, 20 or 50 ms, or stopped after the first grant, a receiver can have a valid signature over obsolete state. [Gray and Cheriton](https://doi.org/10.1145/74850.74870) study leases in file cache consistency. [Zanzibar](https://www.usenix.org/conference/atc19/presentation/pang) relates authorization checks to prior updates. The BSAAP experiment imposes an age limit without delaying the operator's right to revoke or guaranteeing causal consistency.

Both runs gave 60 late deliveries out of 120 for retained status and 30 out of 120 with a 30 ms expiry. Expiry also withheld 51 and 50 valid requests out of 120. The runs share the same host and timing grid. A 35 ms cutoff improved the valid-request count in an offline recalculation, with no change in late deliveries. The trial schedule left a gap in the observed ages. No field recommendation follows. See the [data dictionary](docs/DATA.md) for denominators and time origins.

A practical extension would randomize the timing of arrival across separate hosts, measure clock uncertainty and observe downstream action and recovery. External witnesses could test checkpoint durability without putting participant data on a public ledger.

## Testing the apparent 35 ms advantage

After the replay, we recorded a [follow-up plan](docs/AGE-STUDY.md) and tested both limits on fresh sessions over 80 targets. In each of two runs the longer window allowed ten additional deliveries per 320 revoked requests. It also withheld 19 and 14 fewer messages per 320 valid requests. The [measurements](public/evidence/age) include signed evidence and a derived CSV. This counterexample shows why checking only three target times can miss a cost. The enforced policies ran on separate sessions. Recalculations on the same observations are reported separately.

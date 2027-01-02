# Prospective check of the two age limits

This local analysis plan is written before collecting the two new runs. It is a design record, not a public preregistration. It was motivated by the original fixed-grid replay, so the 35 ms cutoff is a data-informed choice.

## Question

Does increasing the strict age limit from 30 to 35 ms still reduce valid denials without increasing late delivery when attempts include the gap between the original 10 and 40 ms targets?

## Design

Run two complete, separately ordered sweeps on one Linux host. Use the original two-process experiment's 256-byte sealed payload, same enrollment and session protocol, same status authority, 10 ms update interval, common monotonic clock, verified initial active grant, and post-decision minimum forwarding ages of 0, 20, 50 ms or no more updates. At every integer receive target from 1 through 80 ms, test every combination of active or revoked sender, update condition and strict age limit of 30 or 35 ms. The two cutoffs are actually enforced on different sessions. Use fresh keys and single-message sessions. The target time is a lower bound. Use a fixed Fisher–Yates permutation per run with ordering seeds 1729 and 2027. Sampling order has no bearing on cryptographic randomness.

Run 1,280 sessions per sweep. Retain all complete trials, including overshoots. Fail on unexpected exceptions or disagreement between the release decision and the receiver result. Keep rejected incomplete acquisition attempts separate and document any reruns. Neither run is a sample of independent machines or a field workload.

## Primary endpoints

For each sweep, record late deliveries out of 320 revoked trials per limit, and valid requests withheld out of 320 active trials per limit. Report each lag separately with denominators of 80. Report the 35 ms count minus the 30 ms count for each error independently. No choice of one winning threshold, pooling of the two sweeps or significance testing is planned.

## Secondary endpoints

Count active signed statements aged at least 30 but less than 35 ms at the decision, grouping by true state across both arms within each sweep. For these fixed snapshots and only these snapshots the two rules disagree. This calculation on 640 trials per true state is distinct from the executed arms. Report median and 95th percentile scheduling overshoot per sweep. Validate every selected status signature and signed local outcome independently, with the distinction between consistency and outside provenance explicit. Keep the earlier 480-session release check as a separate sensitivity result.

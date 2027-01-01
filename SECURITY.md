# Security boundaries

This is an educational research prototype. Do not enroll production identities, execute received messages or use private data. Use TLS and a reviewed authorization system for real services. The library provides an experimental channel with two roles orchestrated in one realm. It is not an A2A, OAuth, DID or X.509 implementation.

## What the code assumes

- The issuer controls enrollment, revocation and the in-memory registry. A key holder is identified by the signed credential and current serial. No human identity, code integrity or model alignment follows.
- The example binds a single operation to the session. Payload text is opaque data. No executable tool, object-level authorization, content policy or user consent workflow is implemented.
- The caller is trusted. Only the benchmark should select the snapshot and entry comparators. The demo always uses release checking. Time, Web Crypto, runtime and the event loop belong to the trusted boundary.
- Strict sequencing permits one outstanding receive per direction. A transport must deliver in order or establish a new session after loss. Closing a session drops key references. Secrets in a compromised process cannot be protected by JavaScript object visibility.
- Local revocation is synchronous. A release check can occur after transient decryption but before the application receives the value. A downstream action must check authority again. In another process, stale policy replicas and outages require explicit handling.
- A signed checkpoint covers a count and a head. Verify it against a trusted key and independently retained head. A self-contained export cannot prove completeness, freshness or the operator's identity. Audit rows exclude payloads but disclose times, serials, decisions and session digests. A digest alone cannot reconstruct the participants, scope or message. A dev-chain receipt is a reproducibility fixture.

## Additional controls and limits

The delayed-status experiment trusts the parent, the local child process, their bootstrap IPC channel and a common monotonic clock. The receiver pins the child's public key, verifies each signed status for the exact session and serial and enforces version ordering. Missing state fails closed. The age limit starts at issuance and expires at equality. A verified revocation is terminal. While isolated, the cached comparator can still release requests authorized by its last grant. The two-process experiment has no clock synchronization protocol, durable status storage or cross-host service.

The audit file checker reads up to 32 KiB locally. It checks the signature, row linkage and head against the current exchange. Only the signed fields are covered. It cannot prove the identity of an external operator. Changing the input or starting a new run clears the reference values. The optional Anvil adapter retries pending receipts within a bounded poll count and checks the transaction and block before saving the result.

## Operating the research site

Publish only the built dist directory. The Vercel headers restrict framing, origins and device access. No third-party JavaScript or analytics are required. No request sent by the protocol contains user text. Hosting infrastructure may retain normal web request logs. The examples use native randomness and discard state on reload. Do not deploy the archived FastAPI service.

Report suspected security issues privately through the repository owner's established contact or GitHub private vulnerability reporting when enabled. Do not post personal data, credentials, working secrets or confidential logs in public issues.

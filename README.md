# Offline Verification Library

## Project Overview

This library is the cryptographic engine of a decentralized identity verification system designed to perform secure, offline authentication using Self-Sovereign Identity (SSI) principles.

The system solves a critical limitation in standard decentralized identity frameworks: the reliance on active internet connections to check credential revocation status. By combining ephemeral cryptographic keys, time-bounded JSON Web Signatures (JWS), and Opportunistic Synchronization, this library enables physical security checkpoints to cryptographically verify Verifiable Credentials (VCs) and their non-revocation status entirely offline.

The motivating use case is mass-scale event access control: 50,000 attendees entering a stadium where cellular connectivity collapses under congestion. Ticket holders obtain a time-bounded Admission Pass before the event; turnstile verifiers cryptographically authenticate the pass and the ticket entirely offline during peak crowd flow, enforcing both integrity and the event-scoped validity window.

This library is consumed by three companion components:
- [Issuer REST API](https://github.com/AndreaPinonRattia/Thesis-issuer-api)
- [Verifier Mobile Application](https://github.com/AndreaPinonRattia/Thesis-verifier-app)
- [Holder Mobile Wallet](https://github.com/AndreaPinonRattia/Thesis-holder-app)

## System Architecture

A modular TypeScript library acting as the mathematical core of the protocol. It handles:

* **Nested JWS Signatures:** Orchestrating inner Issuer signatures and outer Holder ephemeral signatures.
* **Deterministic Formatting:** Utilizing canonicalization to guarantee strict JSON key order for consistent SHA-256 hash recalculations across different devices.
* **Granular Error Bubbling:** A custom `try-catch` architecture that intercepts low-level cryptographic exceptions (e.g., from `did-jwt`) and bubbles them up as actionable UI errors like *Untrusted Issuer*, *Revocation Token Expired*, or *QR Expired* (`StalePresentationError`).
* **React Native Compatibility:** Both the verifier module (`verifier.ts`) and the holder module (`holder.ts`) are implemented exclusively using pure-JavaScript libraries (`@noble/curves`, `@noble/hashes`) with no dependency on Node.js built-ins or the Web Crypto API (`SubtleCrypto`), enabling execution in the Hermes JavaScript engine.
* **Module Definition and Exports:** Configured with strict `exports` and `"main": "./src/index.ts"` inside `package.json` to act as an encapsulated local package.

### Error Types

| Error | Thrown when |
|---|---|
| `MalformedPayloadError` | JWS payload cannot be parsed |
| `SignatureError` | Holder or Issuer signature is invalid or tampered |
| `StalePresentationError` | QR timestamp slot is older than ~10–20 s |
| `UntrustedIssuerError` | Issuer DID is not in the trusted registry |
| `TokenNotValidYetError` | Admission Pass `nbf` is in the future |
| `TokenExpiredError` | Admission Pass `exp` has passed |
| `CredentialExpiredError` | The inner VC has expired |
| `DataIntegrityError` | SHA-256 hash recalculation does not match the Issuer digest |

## Testing

The library is thoroughly tested using a Bottom-Up methodology to ensure the mathematical and logical resilience of the system.

* **Test Runner:** Jest 29.7.0 configured for strict Node.js ESM environments (`--experimental-vm-modules`).
* **Unit Testing:** Individual actors (Issuer, Holder, Verifier) are tested in isolation. The Verifier suite extensively utilises dynamic mocking (`jest.unstable_mockModule`) to simulate network unreliability, tampered payloads, and registry failures without requiring actual blockchain connectivity.
* **Code Coverage (100%):** Istanbul integration guarantees absolute test coverage. Every single branch, statement, and custom Error bubbling path is mathematically proven to execute as designed, achieving a **100% Code Coverage** metric across all core logic files.

```bash
# Run tests
npm run test

# Run with coverage report
npm run test:coverage

# Run full lifecycle integration demo (requires Infura connectivity)
npm run dev
```

## Protocol Workflows

### Phase 1: Obtaining the Admission Pass (Online, morning of the event)

1. The Holder authenticates with the organiser by presenting a signed Verifiable Presentation containing the ticket VC.
2. The Issuer verifies the ticket is still valid (not refunded or revoked) in their centralised database.
3. The Holder generates a local Ephemeral Key Pair (ES256) and shares the public key.
4. The Issuer binds the Holder's VC, the Ephemeral Public Key, and a Nonce by calculating a deterministic SHA-256 hash via `createIssuerToken()`.
5. The Issuer signs this hash into a time-bounded Admission Pass JWT (`nbf = show − 2 h`, `exp = show end`) and returns it to the Holder.

### Phase 2: Venue Entry and Verification (Offline, at the turnstile)

1. The Holder's app calls `createOfflinePresentation()`, which packages the ticket VC, a timestamp slot (`ts = floor(now / 10)`), and the Admission Pass into a JWS signed by the Private Ephemeral Key.
2. The turnstile's offline device calls `verifyOfflinePresentation()`, which:
   - Parses the JWS and verifies the Holder's ephemeral signature
   - Rejects presentations with a stale timestamp slot (older than ~10–20 s)
   - Validates the inner Issuer signature against the locally cached DID Document
   - Recalculates the SHA-256 payload hash and compares it to the Issuer's digest
3. If all checks pass, `verifyOfflinePresentation()` returns `true`. Any failure throws a typed error from the error hierarchy above.

## Repository Skeleton

```text
lib/
├── coverage/                # Istanbul code coverage reports (100% verified)
├── src/
│   ├── __tests__/
│   │   ├── holder.test.ts   # Holder module unit tests
│   │   ├── issuer.test.ts   # Issuer module unit tests
│   │   └── verifier.test.ts # Verifier module tests (mocked network)
│   ├── demo.ts              # Full lifecycle integration test and QR code generator
│   ├── types.ts             # Strict interfaces (EphemeralPublicKey, payload structures)
│   ├── errors.ts            # Custom typed error hierarchy
│   ├── issuer.ts            # Phase 1: hash canonicalization and token issuance
│   ├── holder.ts            # Phase 2: ephemeral signing and package creation
│   ├── verifier.ts          # Verification engine: signature, timestamp, and hash validation
│   └── index.ts             # Barrel file — public exports
├── jest.config.ts           # Jest testing and ESM configuration
└── package.json
```

## Installation

```bash
git clone https://github.com/Andrea8victoria/offline-verification-lib.git
cd offline-verification-lib
npm install
```

## Standards & Implementation Details

* **Identity and Credential Standards:** W3C Verifiable Credentials (VC) and Verifiable Presentations (VP). Decentralized Identifiers (DIDs), specifically the `did:ethr` method.
* **Cryptographic Standards:** JSON Web Signature (JWS) and JSON Web Tokens (JWT). ECDSA using `secp256k1` (Ethereum) and `P-256` (ES256) curves.
* **Core Libraries:**
  * `@noble/curves` ^1.9.0 — pure-JavaScript P-256 and secp256k1 ECDSA operations.
  * `@noble/hashes` ^2.0.0 — pure-JavaScript SHA-256 implementation.
  * `did-jwt` ^8.0.18 — standards-compliant JWT generation and validation for ES256K Issuer tokens.
  * `did-jwt-vc` ^4.0.16 — Verifiable Credential and Verifiable Presentation JWT handling.
  * `ethr-did` ^3.0.38 — `did:ethr` method implementation.
  * `ethr-did-resolver` ^11.0.5 — DID Document resolution via Infura.
  * `ethers` ^6.15.0 — Ethereum wallet and Infura provider.
  * `canonicalize` ^2.1.0 — deterministic JSON serialization ensuring consistent hash inputs across devices.
* **Testing Frameworks:**
  * `jest` ^29.7.0 combined with `ts-jest` ^29.1.2 for rigorous TypeScript ESM unit testing.
  * `istanbul` (via Jest) for comprehensive branch and statement coverage tracking.
* **Runtime:** Node.js 24.16.0, TypeScript ^5.9.3, ES2020 target.

# ADR-001: Modular Monolith Architecture & Core Technology Stack

- **Status:** Accepted
- **Date:** 2026-12-12

## Context
`iced.cloud` combines URL shortening, policy enforcement, analytics, WebAuthn accounts, ephemeral file-sharing rooms, and WebSocket signaling. Microservices at initial launch would add network hops, distributed transaction overhead (especially for atomic one-time links), and operational complexity.

## Decision
Implement a **Rust Cargo Workspace modular monolith** using Axum + Tokio + SQLx (PostgreSQL) + Valkey, paired with a **SvelteKit + TypeScript** frontend and **Rust → WebAssembly** cryptography (`crates/crypto` + `crates/crypto-wasm`).
Strict crate boundaries (`common`, `core`, `crypto`, `security`, `geoip`, `reputation`, `storage`, `links`, `rooms`, `signaling`, `api`) allow independent testing and future extraction of the signaling layer using Valkey Pub/Sub without rewriting domain logic.

## Consequences
- Single auditable backend binary (`iced-api`) with low latency and zero internal network serialization overhead.
- Atomic PostgreSQL transactions guarantee strict one-time link consistency under high concurrency.
- Signaling horizontal scalability requires configuring Valkey Pub/Sub when running >1 replica.

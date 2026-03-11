# ProgramLens Architecture

## Overview

ProgramLens is a sequential analysis pipeline that takes a Solana program address as input and produces a structured risk report. The architecture prioritizes simplicity, minimal dependencies, and direct RPC interaction.

## Pipeline Flow

```
Input (address)
    │
    ▼
┌─────────────┐
│ Validation   │  → Is it an executable BPF program?
└──────┬──────┘
       │
       ▼
┌─────────────┐
│ Authority    │  → Upgrade/freeze/mint authority status
│ Analyzer     │     Weight: 30%
└──────┬──────┘
       │
       ▼
┌─────────────┐
│ Pattern      │  → BPF bytecode exploit signatures
│ Analyzer     │     Weight: 25%
└──────┬──────┘
       │
       ▼
┌─────────────┐
│ Behavior     │  → On-chain tx history profiling
│ Analyzer     │     Weight: 20%
└──────┬──────┘
       │
       ▼
┌─────────────┐
│ Dependency   │  → CPI call graph mapping
│ Analyzer     │     Weight: 15%
└──────┬──────┘
       │
       ▼
┌─────────────┐
│ Scoring      │  → Weighted composite (+ 10% verification)
│ Engine       │
└──────┬──────┘
       │
       ▼
┌─────────────┐
│ Formatter    │  → Terminal / JSON / Markdown output
└─────────────┘
```

## Module Responsibilities

### `core.py` — Orchestrator
Owns the analysis lifecycle. Creates the RPC client, initializes analyzers, runs them sequentially, collects findings, delegates to scoring engine, and formats output. Single entry point: `ProgramLens.analyze(address)`.

### `config.py` — Configuration
All tunables in one place: RPC endpoints, scoring weights, risk thresholds, behavioral thresholds, known program whitelist, and exploit signature definitions. Uses dataclasses for type safety and validation.

### `cli.py` — CLI Interface
Thin wrapper around `core.py` using argparse. Parses flags, builds `AnalysisConfig`, calls `ProgramLens.analyze()`, handles output routing.

### Analyzers

Each analyzer follows the same contract:
- Takes `SolanaRPC` instance in constructor
- Has async `analyze(address, deep=False)` method
- Returns a result dataclass with `findings: list[dict]` and `raw_score: int`

**AuthorityAnalyzer** — Fetches account info, determines BPF loader version, parses ProgramData account for upgrade authority status.

**PatternAnalyzer** — Fetches raw bytecode, parses BPF instructions via `BPFParser`, runs heuristic checks for known vulnerability patterns (missing signer checks, unchecked arithmetic, arbitrary CPI, etc.).

**BehaviorAnalyzer** — Fetches recent transaction signatures, analyzes timestamps for age calculation, error rate, and activity volume.

**DependencyAnalyzer** — Fetches recent transactions, extracts program IDs from instructions and inner instructions, classifies as known/unknown against the whitelist.

**ScoringEngine** — Pure computation, no I/O. Takes raw scores from all analyzers, applies configurable weights, produces composite score with classification.

### Utils

**SolanaRPC** — Async HTTP client wrapping JSON-RPC calls with retry logic. Methods map 1:1 to Solana RPC methods.

**BPFParser** — Decodes raw BPF bytecode into instruction structs. Extracts structural info: call targets, syscalls, jump targets, ALU/store operations. Used by PatternAnalyzer.

**Formatter** — Output rendering for terminal (rich), JSON, and Markdown. No business logic.

## Data Flow

```
RPC (Solana Mainnet)
    │
    ├── getAccountInfo          → AuthorityAnalyzer
    ├── getAccountInfo (base64) → PatternAnalyzer (bytecode)
    ├── getSignaturesForAddress → BehaviorAnalyzer
    └── getTransaction (×N)    → DependencyAnalyzer
```

## Design Decisions

**Sequential over parallel analyzers** — Authority result can inform later analyzers (e.g., immutable programs get behavioral score discounts). Keeps logic simple and debuggable.

**Heuristic pattern matching over formal verification** — Speed and practicality over completeness. ProgramLens is a triage tool, not a formal verifier.

**Known programs whitelist** — Reduces false positives on well-known infrastructure. Whitelist is small and manually curated.

**Configurable scoring weights** — Different use cases need different risk profiles. DeFi protocols may weight authority higher, NFT platforms may weight patterns higher.

## Website Architecture

The website (`website/index.html`) is a single-file application:
- Pure HTML/CSS/JS, no build tools, no frameworks
- Real Solana wallet connect via `window.phantom.solana` / `window.solflare` APIs
- Direct RPC calls to `api.mainnet-beta.solana.com` from browser
- Reproduces the analysis pipeline in JavaScript for the web dashboard
- SVG logo rendered inline with CSS animations
- Deploy to any static host (Hostinger, Vercel, Netlify, GitHub Pages)

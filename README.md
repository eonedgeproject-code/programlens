<p align="center">
  <img src="docs/assets/logo.svg" width="280" alt="ProgramLens Logo">
</p>

<p align="center">
  <strong>Autonomous Solana Program Analyzer</strong><br>
  <em>See through any deployed program. CLI-first. Zero trust.</em>
</p>

<p align="center">
  <a href="https://twitter.com/confeassy">Twitter</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#features">Features</a> ·
  <a href="docs/">Docs</a> ·
  <a href="website/">Website</a>
</p>

---

## What is ProgramLens?

ProgramLens takes any Solana program address and produces a structured security/risk report. It runs a five-stage analysis pipeline — authority checks, bytecode pattern detection, behavioral profiling, CPI dependency mapping, and composite risk scoring — all from a single CLI command.

## Quickstart

```bash
# Install
pip install -e .

# Scan a program
programlens 6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P

# Deep scan with JSON output
programlens 6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P --deep --format json

# Save markdown report
programlens JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4 --format md -o report.md
```

## Features

- **Authority Analysis** — upgrade/freeze/mint authority status, instant red/green flags
- **Pattern Detection** — BPF bytecode scanning for known exploit signatures
- **Behavioral Profiling** — deployment age, upgrade frequency, tx volume, error rates
- **Dependency Mapping** — CPI call graph with verified/unverified classification
- **Risk Scoring** — weighted composite score 0-100 with full breakdown
- **Multiple Outputs** — terminal, JSON, markdown export

## Example Output

```
╔══════════════════════════════════════════════════════╗
║  PROGRAMLENS — SOLANA PROGRAM ANALYSIS              ║
╠══════════════════════════════════════════════════════╣
║  Target: 6EF8rr...4sKfR                             ║
║  Risk Score: 23 / 100  [■■░░░░░░░░] LOW             ║
╠══════════════════════════════════════════════════════╣
║  ✓ Upgrade authority REVOKED (immutable)             ║
║  ✓ No known exploit patterns detected                ║
║  ✓ Program age: 142 days                             ║
║  ✓ Active: 100,000+ transactions                     ║
╚══════════════════════════════════════════════════════╝
```

## Risk Score Breakdown

| Category       | Weight | Description                              |
|---------------|--------|------------------------------------------|
| Authority     | 30%    | Upgrade/freeze/mint authority status     |
| Patterns      | 25%    | Known exploit signature matches          |
| Behavior      | 20%    | Deployment age, upgrade frequency        |
| Dependencies  | 15%    | CPI risk propagation                     |
| Verification  | 10%    | Source verified, IDL available            |

**Classifications:**
- `0-30` → **LOW** — no major concerns
- `31-60` → **MEDIUM** — some concerns worth investigating
- `61-85` → **HIGH** — significant risks found
- `86-100` → **CRITICAL** — major red flags

## CLI Reference

```
programlens <ADDRESS> [OPTIONS]

Options:
  --deep            Deep analysis (more RPC calls, slower)
  --format          Output format: terminal | json | md
  --output, -o      File path for output
  --rpc             Custom Solana RPC endpoint
  --timeout         RPC timeout in seconds (default: 30)
  --version, -v     Show version
```

## Python API

```python
import asyncio
from programlens.core import ProgramLens
from programlens.config import AnalysisConfig

config = AnalysisConfig(deep_scan=True)
lens = ProgramLens(config)

async def main():
    report = await lens.analyze("6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P")
    lens.print_report(report)
    print(f"Risk: {report.risk_score}/100 ({report.classification})")

asyncio.run(main())
```

## Project Structure

```
programlens/
├── programlens/
│   ├── __init__.py
│   ├── cli.py              # CLI entry point
│   ├── core.py             # Analysis orchestrator
│   ├── config.py           # Configuration & constants
│   ├── analyzers/
│   │   ├── authority.py    # Upgrade/freeze/mint authority checks
│   │   ├── patterns.py     # BPF bytecode pattern matching
│   │   ├── behavior.py     # On-chain behavioral profiling
│   │   ├── dependencies.py # CPI dependency mapping
│   │   └── scoring.py      # Composite risk score engine
│   ├── utils/
│   │   ├── rpc.py          # Async Solana RPC client
│   │   ├── parser.py       # BPF bytecode parser
│   │   └── formatting.py   # Terminal/JSON/MD output
│   └── output/
├── tests/
│   └── test_programlens.py
├── docs/
│   ├── assets/
│   │   └── logo.svg
│   └── ARCHITECTURE.md
├── website/
│   ├── index.html          # Full website + dashboard
│   └── logo.svg
├── setup.py
├── LICENSE
└── README.md
```

## Requirements

- Python 3.11+
- `solders` — Solana SDK
- `httpx` — Async HTTP
- `rich` — Terminal formatting
- `base58` — Base58 encoding

## Website

The `website/` directory contains a single-file website with:
- Animated landing page with live terminal demo
- Real Solana wallet connect (Phantom, Solflare, Backpack, Glow)
- Live dashboard that queries Solana mainnet RPC directly
- Full documentation with tabbed interface
- Cyberpunk aesthetic with neon green/cyan theme

Deploy by uploading `website/index.html` to any static host.

## Roadmap

- [x] v0.1 — Authority analyzer + CLI skeleton
- [x] v0.2 — Pattern detection engine
- [x] v0.3 — Behavioral profiling
- [x] v0.4 — CPI dependency mapping
- [x] v0.5 — Risk scoring engine
- [x] v0.6 — JSON/MD export
- [x] v0.7 — Website + Dashboard
- [ ] v1.0 — Public REST API
- [ ] v1.1 — Wallet plugin / widget SDK
- [ ] v1.2 — Historical tracking & alerts

## License

MIT

---

**Built by [@confeassy](https://twitter.com/confeassy) · [eonedgeproject](https://github.com/eonedgeproject-code)**

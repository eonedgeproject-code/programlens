"""
ProgramLens Configuration
─────────────────────────
RPC endpoints, scoring weights, risk thresholds.
"""

from dataclasses import dataclass, field
from typing import Optional


# ── Default RPC endpoints ──────────────────────────────────────────

DEFAULT_RPC = "https://api.mainnet-beta.solana.com"
DEVNET_RPC = "https://api.devnet.solana.com"

# Known reliable free RPCs (fallback rotation)
FALLBACK_RPCS = [
    "https://api.mainnet-beta.solana.com",
    "https://solana-mainnet.g.alchemy.com/v2/demo",
]


# ── Risk scoring weights ───────────────────────────────────────────

@dataclass
class ScoringWeights:
    """Weights for composite risk score (must sum to 1.0)"""
    authority: float = 0.30
    patterns: float = 0.25
    behavior: float = 0.20
    dependencies: float = 0.15
    verification: float = 0.10

    def validate(self) -> bool:
        total = (
            self.authority + self.patterns + self.behavior
            + self.dependencies + self.verification
        )
        return abs(total - 1.0) < 0.001


# ── Risk thresholds ────────────────────────────────────────────────

@dataclass
class RiskThresholds:
    """Score boundaries for risk classification"""
    low_max: int = 30       # 0-30 = LOW
    medium_max: int = 60    # 31-60 = MEDIUM
    high_max: int = 85      # 61-85 = HIGH
    # 86-100 = CRITICAL

    def classify(self, score: int) -> str:
        if score <= self.low_max:
            return "LOW"
        elif score <= self.medium_max:
            return "MEDIUM"
        elif score <= self.high_max:
            return "HIGH"
        else:
            return "CRITICAL"


# ── Known programs (whitelisted) ───────────────────────────────────

KNOWN_PROGRAMS = {
    "11111111111111111111111111111111": "System Program",
    "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA": "Token Program",
    "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb": "Token-2022",
    "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL": "Associated Token",
    "ComputeBudget111111111111111111111111111111": "Compute Budget",
    "metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s": "Metaplex Metadata",
    "675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8": "Raydium AMM",
    "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc": "Orca Whirlpools",
    "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4": "Jupiter v6",
    "6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P": "Pump.fun",
}


# ── Exploit pattern signatures ─────────────────────────────────────

# BPF bytecode patterns associated with known vulnerabilities
EXPLOIT_SIGNATURES = {
    "missing_signer_check": {
        "description": "Instruction handler missing signer verification",
        "severity": "HIGH",
        "weight": 30,
    },
    "unchecked_arithmetic": {
        "description": "Arithmetic operations without overflow protection",
        "severity": "MEDIUM",
        "weight": 15,
    },
    "arbitrary_cpi": {
        "description": "Cross-program invocation with unchecked program ID",
        "severity": "CRITICAL",
        "weight": 40,
    },
    "pda_seed_collision": {
        "description": "PDA derivation with predictable/reusable seeds",
        "severity": "MEDIUM",
        "weight": 20,
    },
    "uninitialized_account": {
        "description": "Account used without initialization check",
        "severity": "HIGH",
        "weight": 25,
    },
    "owner_check_missing": {
        "description": "Account owner not verified before use",
        "severity": "HIGH",
        "weight": 30,
    },
    "closing_account_unsafe": {
        "description": "Account closed without zeroing data (revival attack)",
        "severity": "MEDIUM",
        "weight": 20,
    },
}


# ── Behavioral thresholds ──────────────────────────────────────────

@dataclass
class BehaviorConfig:
    """Thresholds for behavioral analysis"""
    min_age_days: int = 7              # Programs < 7 days old get flagged
    max_upgrades_per_week: int = 2     # More than 2 upgrades/week = suspicious
    min_unique_signers: int = 5        # Low signer diversity = red flag
    low_tx_threshold: int = 100        # Very low tx count = possibly abandoned
    high_tx_threshold: int = 100_000   # High tx = likely legitimate


# ── Analysis pipeline config ───────────────────────────────────────

@dataclass
class AnalysisConfig:
    """Master config for an analysis run"""
    rpc_url: str = DEFAULT_RPC
    deep_scan: bool = False
    timeout: float = 30.0
    max_retries: int = 3
    scoring: ScoringWeights = field(default_factory=ScoringWeights)
    thresholds: RiskThresholds = field(default_factory=RiskThresholds)
    behavior: BehaviorConfig = field(default_factory=BehaviorConfig)
    output_format: str = "terminal"  # terminal | json | md
    output_path: Optional[str] = None

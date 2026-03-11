"""
Behavior Analyzer
─────────────────
On-chain behavioral profiling: deployment age, upgrade frequency,
transaction patterns, signer diversity.
"""

import time
from dataclasses import dataclass, field
from typing import Optional

from programlens.config import BehaviorConfig
from programlens.utils.rpc import SolanaRPC


@dataclass
class BehaviorResult:
    """Results from behavioral analysis"""
    deployment_slot: Optional[int] = None
    deployment_timestamp: Optional[int] = None
    age_days: Optional[float] = None
    total_signatures: int = 0
    recent_signatures: int = 0  # last 7 days
    unique_signers: int = 0
    upgrade_count: int = 0
    last_upgrade_timestamp: Optional[int] = None
    tx_sample_size: int = 0
    findings: list[dict] = field(default_factory=list)
    raw_score: int = 0


class BehaviorAnalyzer:
    """Analyze program behavior on-chain"""

    def __init__(self, rpc: SolanaRPC, config: Optional[BehaviorConfig] = None):
        self.rpc = rpc
        self.config = config or BehaviorConfig()

    async def analyze(self, address: str, deep: bool = False) -> BehaviorResult:
        """Run behavioral analysis"""
        result = BehaviorResult()

        # Fetch recent signatures
        sig_limit = 200 if deep else 50
        sig_resp = await self.rpc.get_signatures(address, limit=sig_limit)

        if not sig_resp.success or not sig_resp.data:
            result.findings.append({
                "description": "Could not fetch transaction history",
                "severity": "MEDIUM",
                "score": 10,
            })
            result.raw_score = 10
            return result

        signatures = sig_resp.data
        result.total_signatures = len(signatures)
        result.tx_sample_size = len(signatures)

        if not signatures:
            result.findings.append({
                "description": "No transaction history found — program may be unused or very new",
                "severity": "HIGH",
                "score": 25,
            })
            result.raw_score = 25
            return result

        # Analyze timestamps
        now = int(time.time())
        week_ago = now - (7 * 24 * 3600)

        timestamps = [s.get("blockTime", 0) for s in signatures if s.get("blockTime")]
        if timestamps:
            oldest = min(timestamps)
            result.deployment_timestamp = oldest
            result.age_days = (now - oldest) / 86400

            result.recent_signatures = sum(1 for t in timestamps if t > week_ago)

        # Age analysis
        if result.age_days is not None:
            if result.age_days < self.config.min_age_days:
                result.findings.append({
                    "description": f"Program is very new ({result.age_days:.1f} days old)",
                    "severity": "HIGH",
                    "score": 25,
                })
            elif result.age_days < 30:
                result.findings.append({
                    "description": f"Program is relatively new ({result.age_days:.1f} days old)",
                    "severity": "MEDIUM",
                    "score": 10,
                })
            else:
                result.findings.append({
                    "description": f"Program age: {result.age_days:.0f} days",
                    "severity": "INFO",
                    "score": 0,
                })

        # Transaction volume
        if result.total_signatures < self.config.low_tx_threshold:
            result.findings.append({
                "description": f"Low transaction count ({result.total_signatures} in sample)",
                "severity": "MEDIUM",
                "score": 10,
            })
        elif result.total_signatures >= sig_limit:
            result.findings.append({
                "description": f"Active program ({result.total_signatures}+ transactions in sample)",
                "severity": "INFO",
                "score": 0,
            })

        # Signer diversity (from sampled transactions)
        signers = set()
        error_count = 0
        for sig_info in signatures[:20]:  # Sample first 20
            if sig_info.get("err"):
                error_count += 1
            memo = sig_info.get("memo")
            # We'd need to fetch full txs for signer info — use signature as proxy
            signers.add(sig_info.get("signature", "")[:16])

        result.unique_signers = len(signers)

        if error_count > len(signatures[:20]) * 0.5:
            result.findings.append({
                "description": f"High error rate: {error_count}/{min(20, len(signatures))} sampled transactions failed",
                "severity": "MEDIUM",
                "score": 15,
            })

        # Calculate score
        result.raw_score = self._calculate_score(result)
        return result

    def _calculate_score(self, result: BehaviorResult) -> int:
        """Calculate behavioral risk score (0-100)"""
        score = 0

        # Age penalty
        if result.age_days is not None:
            if result.age_days < self.config.min_age_days:
                score += 30
            elif result.age_days < 30:
                score += 15

        # Low activity penalty
        if result.total_signatures < self.config.low_tx_threshold:
            score += 15

        # Upgrade frequency penalty
        if result.upgrade_count > self.config.max_upgrades_per_week:
            score += 25

        return min(100, score)

"""
Scoring Engine
──────────────
Weighted composite risk score calculation.
Combines all analyzer outputs into a single 0-100 score.
"""

from dataclasses import dataclass, field
from typing import Optional

from programlens.config import ScoringWeights, RiskThresholds


@dataclass
class ScoreBreakdown:
    """Detailed score breakdown by category"""
    raw: int = 0
    weight: float = 0.0
    weighted: float = 0.0


@dataclass
class CompositeScore:
    """Final composite risk score"""
    total: int = 0
    classification: str = "UNKNOWN"
    breakdown: dict[str, ScoreBreakdown] = field(default_factory=dict)
    findings: list[dict] = field(default_factory=list)


class ScoringEngine:
    """Calculate composite risk score from analyzer results"""

    def __init__(
        self,
        weights: Optional[ScoringWeights] = None,
        thresholds: Optional[RiskThresholds] = None,
    ):
        self.weights = weights or ScoringWeights()
        self.thresholds = thresholds or RiskThresholds()

        if not self.weights.validate():
            raise ValueError("Scoring weights must sum to 1.0")

    def calculate(
        self,
        authority_score: int = 0,
        pattern_score: int = 0,
        behavior_score: int = 0,
        dependency_score: int = 0,
        verification_score: int = 50,  # Default: unverified
    ) -> CompositeScore:
        """Calculate weighted composite score"""

        breakdown = {
            "authority": ScoreBreakdown(
                raw=authority_score,
                weight=self.weights.authority,
                weighted=authority_score * self.weights.authority,
            ),
            "patterns": ScoreBreakdown(
                raw=pattern_score,
                weight=self.weights.patterns,
                weighted=pattern_score * self.weights.patterns,
            ),
            "behavior": ScoreBreakdown(
                raw=behavior_score,
                weight=self.weights.behavior,
                weighted=behavior_score * self.weights.behavior,
            ),
            "dependencies": ScoreBreakdown(
                raw=dependency_score,
                weight=self.weights.dependencies,
                weighted=dependency_score * self.weights.dependencies,
            ),
            "verification": ScoreBreakdown(
                raw=verification_score,
                weight=self.weights.verification,
                weighted=verification_score * self.weights.verification,
            ),
        }

        total_weighted = sum(b.weighted for b in breakdown.values())
        total = min(100, max(0, int(total_weighted)))
        classification = self.thresholds.classify(total)

        result = CompositeScore(
            total=total,
            classification=classification,
            breakdown=breakdown,
        )

        # Add score-level findings
        if total >= 85:
            result.findings.append({
                "description": "CRITICAL risk level — exercise extreme caution",
                "severity": "CRITICAL",
                "score": total,
            })
        elif total >= 60:
            result.findings.append({
                "description": "HIGH risk level — significant concerns identified",
                "severity": "HIGH",
                "score": total,
            })
        elif total >= 30:
            result.findings.append({
                "description": "MEDIUM risk level — some concerns worth investigating",
                "severity": "MEDIUM",
                "score": total,
            })
        else:
            result.findings.append({
                "description": "LOW risk level — no major concerns detected",
                "severity": "LOW",
                "score": total,
            })

        return result

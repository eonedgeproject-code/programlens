"""
ProgramLens Test Suite
──────────────────────
Unit tests for config, parser, scoring, and formatting.
"""

import json
import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from programlens.config import (
    ScoringWeights,
    RiskThresholds,
    BehaviorConfig,
    AnalysisConfig,
    KNOWN_PROGRAMS,
    EXPLOIT_SIGNATURES,
)
from programlens.utils.parser import BPFParser, BPFInstruction, ProgramStructure
from programlens.utils.formatting import Formatter
from programlens.analyzers.scoring import ScoringEngine, CompositeScore


# ── Config Tests ───────────────────────────────────────────────

class TestScoringWeights:
    def test_default_weights_valid(self):
        w = ScoringWeights()
        assert w.validate()

    def test_invalid_weights(self):
        w = ScoringWeights(authority=0.5, patterns=0.5, behavior=0.5)
        assert not w.validate()

    def test_custom_weights(self):
        w = ScoringWeights(
            authority=0.20, patterns=0.20, behavior=0.20,
            dependencies=0.20, verification=0.20,
        )
        assert w.validate()


class TestRiskThresholds:
    def test_classify_low(self):
        t = RiskThresholds()
        assert t.classify(0) == "LOW"
        assert t.classify(30) == "LOW"

    def test_classify_medium(self):
        t = RiskThresholds()
        assert t.classify(31) == "MEDIUM"
        assert t.classify(60) == "MEDIUM"

    def test_classify_high(self):
        t = RiskThresholds()
        assert t.classify(61) == "HIGH"
        assert t.classify(85) == "HIGH"

    def test_classify_critical(self):
        t = RiskThresholds()
        assert t.classify(86) == "CRITICAL"
        assert t.classify(100) == "CRITICAL"


class TestKnownPrograms:
    def test_system_program_known(self):
        assert "11111111111111111111111111111111" in KNOWN_PROGRAMS

    def test_token_program_known(self):
        assert "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA" in KNOWN_PROGRAMS

    def test_jupiter_known(self):
        assert "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4" in KNOWN_PROGRAMS


class TestExploitSignatures:
    def test_signatures_have_required_fields(self):
        for key, sig in EXPLOIT_SIGNATURES.items():
            assert "description" in sig
            assert "severity" in sig
            assert "weight" in sig
            assert sig["severity"] in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
            assert 0 <= sig["weight"] <= 100


# ── Parser Tests ───────────────────────────────────────────────

class TestBPFParser:
    def test_empty_bytecode(self):
        parser = BPFParser()
        result = parser.parse(b"")
        assert result.total_instructions == 0
        assert result.total_bytes == 0

    def test_single_instruction(self):
        parser = BPFParser()
        # Minimal 8-byte BPF instruction (BPF_EXIT)
        bytecode = bytes([0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        result = parser.parse(bytecode)
        assert result.total_instructions == 1
        assert result.total_bytes == 8

    def test_instruction_properties(self):
        instr = BPFInstruction(offset=0, opcode=0x85, dst_reg=0, src_reg=0, off=0, imm=0)
        assert instr.is_call
        assert not instr.is_exit

        instr2 = BPFInstruction(offset=0, opcode=0x95, dst_reg=0, src_reg=0, off=0, imm=0)
        assert instr2.is_exit
        assert not instr2.is_call

    def test_alu_detection(self):
        instr = BPFInstruction(offset=0, opcode=0x04, dst_reg=0, src_reg=0, off=0, imm=1)
        assert instr.is_alu

    def test_store_detection(self):
        instr = BPFInstruction(offset=0, opcode=0x62, dst_reg=0, src_reg=0, off=0, imm=0)
        assert instr.is_store


# ── Scoring Tests ──────────────────────────────────────────────

class TestScoringEngine:
    def test_zero_scores(self):
        engine = ScoringEngine()
        result = engine.calculate(0, 0, 0, 0, 0)
        assert result.total == 0
        assert result.classification == "LOW"

    def test_max_scores(self):
        engine = ScoringEngine()
        result = engine.calculate(100, 100, 100, 100, 100)
        assert result.total == 100
        assert result.classification == "CRITICAL"

    def test_weighted_calculation(self):
        engine = ScoringEngine()
        # Only authority at 100, rest at 0 → should be 30 (0.30 weight)
        result = engine.calculate(100, 0, 0, 0, 0)
        assert result.total == 30
        assert result.classification == "LOW"

    def test_breakdown_present(self):
        engine = ScoringEngine()
        result = engine.calculate(50, 60, 40, 30, 20)
        assert "authority" in result.breakdown
        assert "patterns" in result.breakdown
        assert "behavior" in result.breakdown
        assert "dependencies" in result.breakdown
        assert "verification" in result.breakdown

    def test_invalid_weights_raises(self):
        with pytest.raises(ValueError):
            ScoringEngine(weights=ScoringWeights(authority=0.9))


# ── Formatter Tests ────────────────────────────────────────────

class TestFormatter:
    def test_to_json(self):
        fmt = Formatter()
        report = {"address": "test123", "risk_score": 50}
        output = fmt.to_json(report)
        parsed = json.loads(output)
        assert parsed["address"] == "test123"
        assert parsed["risk_score"] == 50

    def test_to_markdown(self):
        fmt = Formatter()
        report = {
            "address": "test123",
            "risk_score": 50,
            "classification": "MEDIUM",
            "deep_scan": False,
            "score_breakdown": {},
            "findings": [
                {"description": "Test finding", "severity": "HIGH"}
            ],
            "metadata": {"scan_type": "standard"},
            "version": "0.1.0",
        }
        md = fmt.to_markdown(report)
        assert "# ProgramLens Analysis Report" in md
        assert "test123" in md
        assert "50 / 100" in md

    def test_severity_icon(self):
        assert "✖" in Formatter._severity_icon("CRITICAL")
        assert "⚠" in Formatter._severity_icon("HIGH")
        assert "ℹ" in Formatter._severity_icon("INFO")


# ── Integration-style Tests ────────────────────────────────────

class TestAnalysisConfig:
    def test_default_config(self):
        config = AnalysisConfig()
        assert config.rpc_url
        assert config.scoring.validate()
        assert config.output_format == "terminal"

    def test_custom_config(self):
        config = AnalysisConfig(
            rpc_url="https://custom.rpc.com",
            deep_scan=True,
            output_format="json",
        )
        assert config.rpc_url == "https://custom.rpc.com"
        assert config.deep_scan
        assert config.output_format == "json"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])

"""
Pattern Analyzer
────────────────
Detect known exploit patterns in BPF bytecode.
Heuristic-based — not a formal verifier, but catches common issues.
"""

from dataclasses import dataclass, field
from typing import Optional

from programlens.config import EXPLOIT_SIGNATURES
from programlens.utils.parser import BPFParser, ProgramStructure
from programlens.utils.rpc import SolanaRPC


@dataclass
class PatternResult:
    """Results from pattern analysis"""
    patterns_checked: int = 0
    patterns_matched: list[str] = field(default_factory=list)
    program_structure: Optional[ProgramStructure] = None
    findings: list[dict] = field(default_factory=list)
    raw_score: int = 0


class PatternAnalyzer:
    """Detect exploit patterns in program bytecode"""

    def __init__(self, rpc: SolanaRPC):
        self.rpc = rpc
        self.parser = BPFParser()

    async def analyze(self, address: str, deep: bool = False) -> PatternResult:
        """Run pattern analysis on program bytecode"""
        result = PatternResult()

        # Fetch program bytecode
        resp = await self.rpc.get_account_info(address, encoding="base64")
        if not resp.success or not resp.data or not resp.data.get("value"):
            result.findings.append({
                "description": "Could not fetch program bytecode",
                "severity": "HIGH",
                "score": 20,
            })
            result.raw_score = 20
            return result

        account = resp.data["value"]
        data = account.get("data", [None])

        if not data or not data[0]:
            result.findings.append({
                "description": "Program has no bytecode data",
                "severity": "CRITICAL",
                "score": 40,
            })
            result.raw_score = 40
            return result

        # Parse bytecode
        try:
            structure = self.parser.parse_base64(data[0])
            result.program_structure = structure
        except Exception as e:
            result.findings.append({
                "description": f"Bytecode parsing failed: {str(e)[:80]}",
                "severity": "MEDIUM",
                "score": 15,
            })
            result.raw_score = 15
            return result

        # Run pattern checks
        result.patterns_checked = len(EXPLOIT_SIGNATURES)

        self._check_cpi_patterns(structure, result)
        self._check_arithmetic_patterns(structure, result)
        self._check_structural_patterns(structure, result)

        if deep:
            self._deep_analysis(structure, result)

        # No patterns found = good
        if not result.patterns_matched:
            result.findings.append({
                "description": "No known exploit patterns detected",
                "severity": "INFO",
                "score": 0,
            })

        # Calculate score
        result.raw_score = self._calculate_score(result)
        return result

    def _check_cpi_patterns(self, structure: ProgramStructure, result: PatternResult):
        """Check CPI-related vulnerability patterns"""
        if structure.has_invoke_signed:
            result.findings.append({
                "description": f"Program makes CPI calls ({structure.cpi_calls} invoke_signed detected)",
                "severity": "INFO",
                "score": 0,
            })

            # Heuristic: many CPI calls without proportional jump guards
            # could indicate missing program ID checks
            if structure.cpi_calls > 3 and len(structure.jump_targets) < structure.cpi_calls * 2:
                result.patterns_matched.append("arbitrary_cpi")
                result.findings.append({
                    "description": EXPLOIT_SIGNATURES["arbitrary_cpi"]["description"],
                    "severity": EXPLOIT_SIGNATURES["arbitrary_cpi"]["severity"],
                    "score": EXPLOIT_SIGNATURES["arbitrary_cpi"]["weight"],
                })

    def _check_arithmetic_patterns(self, structure: ProgramStructure, result: PatternResult):
        """Check for unchecked arithmetic patterns"""
        if structure.total_instructions == 0:
            return

        alu_ratio = structure.alu_operations / structure.total_instructions

        # High ALU ratio with few jumps suggests missing overflow checks
        if alu_ratio > 0.15 and structure.alu_operations > 50:
            jump_ratio = len(structure.jump_targets) / max(1, structure.alu_operations)
            if jump_ratio < 0.3:
                result.patterns_matched.append("unchecked_arithmetic")
                result.findings.append({
                    "description": EXPLOIT_SIGNATURES["unchecked_arithmetic"]["description"],
                    "severity": EXPLOIT_SIGNATURES["unchecked_arithmetic"]["severity"],
                    "score": EXPLOIT_SIGNATURES["unchecked_arithmetic"]["weight"],
                })

    def _check_structural_patterns(self, structure: ProgramStructure, result: PatternResult):
        """Check structural patterns for common issues"""
        # Very small program (< 100 instructions) — possibly a proxy/stub
        if structure.total_instructions < 100 and structure.has_invoke_signed:
            result.findings.append({
                "description": "Very small program with CPI — possible proxy/forwarding contract",
                "severity": "MEDIUM",
                "score": 15,
            })

        # Program size info
        size_kb = structure.total_bytes / 1024
        result.findings.append({
            "description": f"Program size: {size_kb:.1f} KB, {structure.total_instructions} instructions, {structure.function_count} functions",
            "severity": "INFO",
            "score": 0,
        })

    def _deep_analysis(self, structure: ProgramStructure, result: PatternResult):
        """Extended analysis for --deep flag"""
        # Analyze syscall diversity
        unique_syscalls = set(structure.syscalls)
        result.findings.append({
            "description": f"Syscall profile: {len(unique_syscalls)} unique syscalls used",
            "severity": "INFO",
            "score": 0,
        })

        # Check for sol_log usage (debug logging left in production)
        log_count = sum(1 for s in structure.syscalls if "log" in s)
        if log_count > 10:
            result.findings.append({
                "description": f"Excessive logging detected ({log_count} sol_log calls) — debug code in production?",
                "severity": "LOW",
                "score": 5,
            })

        # Check instruction density (instructions per function)
        if structure.function_count > 0:
            density = structure.total_instructions / structure.function_count
            if density > 500:
                result.findings.append({
                    "description": f"High function complexity (avg {density:.0f} instructions/function)",
                    "severity": "LOW",
                    "score": 5,
                })

    def _calculate_score(self, result: PatternResult) -> int:
        """Calculate pattern risk score (0-100)"""
        score = 0
        for pattern_key in result.patterns_matched:
            if pattern_key in EXPLOIT_SIGNATURES:
                score += EXPLOIT_SIGNATURES[pattern_key]["weight"]
        return min(100, score)

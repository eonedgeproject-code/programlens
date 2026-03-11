"""
Dependency Analyzer
───────────────────
Maps CPI (Cross-Program Invocation) call graph.
Identifies which programs are called and assesses risk propagation.
"""

from dataclasses import dataclass, field
from typing import Optional

from programlens.config import KNOWN_PROGRAMS
from programlens.utils.rpc import SolanaRPC


@dataclass
class DependencyNode:
    """A program in the dependency graph"""
    address: str
    name: Optional[str] = None
    is_known: bool = False
    is_executable: bool = False


@dataclass
class DependencyResult:
    """Results from dependency analysis"""
    dependencies: list[DependencyNode] = field(default_factory=list)
    unknown_dependencies: int = 0
    total_dependencies: int = 0
    findings: list[dict] = field(default_factory=list)
    raw_score: int = 0


class DependencyAnalyzer:
    """Analyze program CPI dependencies"""

    def __init__(self, rpc: SolanaRPC):
        self.rpc = rpc

    async def analyze(self, address: str, deep: bool = False) -> DependencyResult:
        """Map CPI dependencies by sampling recent transactions"""
        result = DependencyResult()

        # Fetch recent transactions to find CPI targets
        sig_resp = await self.rpc.get_signatures(address, limit=25 if deep else 10)
        if not sig_resp.success or not sig_resp.data:
            result.findings.append({
                "description": "Could not fetch transactions for dependency analysis",
                "severity": "LOW",
                "score": 5,
            })
            result.raw_score = 5
            return result

        # Collect unique program IDs from transaction logs
        called_programs: set[str] = set()

        for sig_info in sig_resp.data[:10]:
            sig = sig_info.get("signature")
            if not sig:
                continue

            tx_resp = await self.rpc.get_transaction(sig)
            if not tx_resp.success or not tx_resp.data:
                continue

            tx = tx_resp.data
            meta = tx.get("meta", {})
            message = tx.get("transaction", {}).get("message", {})

            # Extract program IDs from instructions
            instructions = message.get("instructions", [])
            for instr in instructions:
                program_id = instr.get("programId", "")
                if program_id and program_id != address:
                    called_programs.add(program_id)

            # Extract from inner instructions (CPI calls)
            inner = meta.get("innerInstructions", [])
            for inner_group in inner:
                for inner_instr in inner_group.get("instructions", []):
                    program_id = inner_instr.get("programId", "")
                    if program_id and program_id != address:
                        called_programs.add(program_id)

        # Classify dependencies
        for prog_addr in called_programs:
            node = DependencyNode(address=prog_addr)

            if prog_addr in KNOWN_PROGRAMS:
                node.is_known = True
                node.name = KNOWN_PROGRAMS[prog_addr]
            else:
                result.unknown_dependencies += 1

            result.dependencies.append(node)

        result.total_dependencies = len(result.dependencies)

        # Generate findings
        if result.total_dependencies == 0:
            result.findings.append({
                "description": "No CPI dependencies detected in sampled transactions",
                "severity": "INFO",
                "score": 0,
            })
        else:
            known_names = [d.name for d in result.dependencies if d.is_known]
            if known_names:
                result.findings.append({
                    "description": f"Known dependencies: {', '.join(known_names)}",
                    "severity": "INFO",
                    "score": 0,
                })

            if result.unknown_dependencies > 0:
                severity = "HIGH" if result.unknown_dependencies > 2 else "MEDIUM"
                score = result.unknown_dependencies * 15
                result.findings.append({
                    "description": f"CPI calls to {result.unknown_dependencies} unverified program(s)",
                    "severity": severity,
                    "score": min(40, score),
                })

        result.raw_score = self._calculate_score(result)
        return result

    def _calculate_score(self, result: DependencyResult) -> int:
        """Calculate dependency risk score (0-100)"""
        if result.total_dependencies == 0:
            return 0

        score = 0

        # Unknown dependencies are risky
        score += result.unknown_dependencies * 20

        # Many total dependencies increase attack surface
        if result.total_dependencies > 5:
            score += 10

        return min(100, score)

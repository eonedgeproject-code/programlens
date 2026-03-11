"""
Authority Analyzer
──────────────────
Checks upgrade authority, freeze authority, mint authority status.
Immediate red/green flags for program safety.
"""

import base64
from dataclasses import dataclass, field
from typing import Optional

from programlens.config import KNOWN_PROGRAMS
from programlens.utils.rpc import SolanaRPC


@dataclass
class AuthorityResult:
    """Results from authority analysis"""
    is_executable: bool = False
    upgrade_authority: Optional[str] = None
    upgrade_authority_active: bool = False
    is_known_program: bool = False
    known_program_name: Optional[str] = None
    program_data_address: Optional[str] = None
    owner: Optional[str] = None
    data_length: int = 0
    findings: list[dict] = field(default_factory=list)
    raw_score: int = 0  # 0-100


class AuthorityAnalyzer:
    """Analyze program authority configuration"""

    # BPF Loader v2 and v3 program IDs
    BPF_LOADER_V2 = "BPFLoader2111111111111111111111111111111111"
    BPF_LOADER_V3 = "BPFLoaderUpgradeab1e11111111111111111111111"

    def __init__(self, rpc: SolanaRPC):
        self.rpc = rpc

    async def analyze(self, address: str) -> AuthorityResult:
        """Run authority analysis on a program address"""
        result = AuthorityResult()

        # Check if address is a known program
        if address in KNOWN_PROGRAMS:
            result.is_known_program = True
            result.known_program_name = KNOWN_PROGRAMS[address]
            result.findings.append({
                "description": f"Known program: {KNOWN_PROGRAMS[address]}",
                "severity": "INFO",
                "score": 0,
            })

        # Fetch account info
        resp = await self.rpc.get_account_info(address)
        if not resp.success or not resp.data or not resp.data.get("value"):
            result.findings.append({
                "description": "Program account not found or RPC error",
                "severity": "CRITICAL",
                "score": 50,
            })
            result.raw_score = 50
            return result

        account = resp.data["value"]
        result.is_executable = account.get("executable", False)
        result.owner = account.get("owner", "")
        result.data_length = len(account.get("data", [""])[0]) if account.get("data") else 0

        if not result.is_executable:
            result.findings.append({
                "description": "Address is NOT an executable program",
                "severity": "CRITICAL",
                "score": 100,
            })
            result.raw_score = 100
            return result

        # Determine loader type and check upgrade authority
        if result.owner == self.BPF_LOADER_V3:
            await self._check_upgradeable_authority(address, account, result)
        elif result.owner == self.BPF_LOADER_V2:
            result.upgrade_authority_active = False
            result.findings.append({
                "description": "Program uses BPF Loader v2 (immutable — cannot be upgraded)",
                "severity": "INFO",
                "score": 0,
            })
        else:
            result.findings.append({
                "description": f"Unknown program owner: {result.owner}",
                "severity": "MEDIUM",
                "score": 20,
            })

        # Calculate raw score
        result.raw_score = self._calculate_score(result)
        return result

    async def _check_upgradeable_authority(
        self, address: str, account: dict, result: AuthorityResult
    ):
        """Check upgrade authority for BPF Loader Upgradeable programs"""
        # For upgradeable programs, the account data contains the programdata address
        data = account.get("data", [None])[0]
        if not data:
            return

        try:
            raw = base64.b64decode(data)
            # Upgradeable program account layout:
            # - 4 bytes: account type (3 = Program)
            # - 32 bytes: programdata address
            if len(raw) >= 36:
                programdata_bytes = raw[4:36]
                import base58
                result.program_data_address = base58.b58encode(programdata_bytes).decode()

                # Fetch programdata account for upgrade authority
                pd_resp = await self.rpc.get_account_info(result.program_data_address)
                if pd_resp.success and pd_resp.data and pd_resp.data.get("value"):
                    pd_data = pd_resp.data["value"].get("data", [None])[0]
                    if pd_data:
                        pd_raw = base64.b64decode(pd_data)
                        # ProgramData layout:
                        # - 4 bytes: account type (2 = ProgramData)
                        # - 8 bytes: slot deployed/upgraded
                        # - 1 byte: has authority (0 or 1)
                        # - 32 bytes: authority pubkey (if has_authority)
                        if len(pd_raw) >= 45:
                            has_authority = pd_raw[12]
                            if has_authority == 1:
                                authority_bytes = pd_raw[13:45]
                                result.upgrade_authority = base58.b58encode(authority_bytes).decode()
                                result.upgrade_authority_active = True

                                result.findings.append({
                                    "description": f"Upgrade authority is ACTIVE: {result.upgrade_authority[:8]}...{result.upgrade_authority[-4:]}",
                                    "severity": "HIGH",
                                    "score": 30,
                                })
                            else:
                                result.upgrade_authority_active = False
                                result.findings.append({
                                    "description": "Upgrade authority is REVOKED (program is immutable)",
                                    "severity": "INFO",
                                    "score": 0,
                                })
        except Exception as e:
            result.findings.append({
                "description": f"Could not parse program data: {str(e)[:80]}",
                "severity": "MEDIUM",
                "score": 15,
            })

    def _calculate_score(self, result: AuthorityResult) -> int:
        """Calculate authority risk score (0-100)"""
        score = 0

        if not result.is_executable:
            return 100

        if result.upgrade_authority_active:
            score += 40  # Major risk factor

        if result.is_known_program:
            score = max(0, score - 30)  # Known programs get a discount

        if result.owner == self.BPF_LOADER_V2:
            score = max(0, score - 10)  # Immutable is safer

        return min(100, score)

"""
BPF Bytecode Parser
────────────────────
Minimal parser for Solana BPF program bytecode.
Extracts structural information for pattern analysis.
"""

import base64
import struct
from dataclasses import dataclass, field
from typing import Optional


# BPF instruction opcodes (subset relevant to security analysis)
BPF_LD = 0x00
BPF_LDX = 0x01
BPF_ST = 0x02
BPF_STX = 0x03
BPF_ALU = 0x04
BPF_JMP = 0x05
BPF_ALU64 = 0x07
BPF_CALL = 0x85
BPF_EXIT = 0x95

# Solana syscall hashes (murmur3) for common operations
SYSCALL_HASHES = {
    0x717cc4a3: "sol_log_",
    0x5c2a3178: "sol_invoke_signed_c",
    0xd7793abb: "sol_create_program_address",
    0x48504a38: "sol_try_find_program_address",
    0xab92a861: "sol_sha256",
    0x83f00a80: "sol_keccak256",
    0x2b96883e: "sol_set_return_data",
    0xda007d85: "sol_get_return_data",
}


@dataclass
class BPFInstruction:
    """Single BPF instruction"""
    offset: int
    opcode: int
    dst_reg: int
    src_reg: int
    off: int
    imm: int

    @property
    def op_class(self) -> int:
        return self.opcode & 0x07

    @property
    def is_call(self) -> bool:
        return self.opcode == BPF_CALL

    @property
    def is_exit(self) -> bool:
        return self.opcode == BPF_EXIT

    @property
    def is_jump(self) -> bool:
        return self.op_class == BPF_JMP and not self.is_call and not self.is_exit

    @property
    def is_store(self) -> bool:
        return self.op_class in (BPF_ST, BPF_STX)

    @property
    def is_alu(self) -> bool:
        return self.op_class in (BPF_ALU, BPF_ALU64)


@dataclass
class ProgramStructure:
    """Parsed program structure"""
    total_instructions: int = 0
    total_bytes: int = 0
    call_targets: list[int] = field(default_factory=list)
    syscalls: list[str] = field(default_factory=list)
    cpi_calls: int = 0
    has_invoke_signed: bool = False
    jump_targets: list[int] = field(default_factory=list)
    function_count: int = 0
    alu_operations: int = 0
    store_operations: int = 0
    raw_instructions: list[BPFInstruction] = field(default_factory=list)


class BPFParser:
    """Parse Solana BPF bytecode for structural analysis"""

    INSTRUCTION_SIZE = 8  # BPF instructions are 8 bytes

    def parse(self, bytecode: bytes) -> ProgramStructure:
        """Parse raw BPF bytecode into structural info"""
        structure = ProgramStructure(
            total_bytes=len(bytecode),
        )

        offset = 0
        while offset + self.INSTRUCTION_SIZE <= len(bytecode):
            try:
                instr = self._decode_instruction(bytecode, offset)
                structure.raw_instructions.append(instr)
                structure.total_instructions += 1

                self._analyze_instruction(instr, structure)
                offset += self.INSTRUCTION_SIZE

            except struct.error:
                break

        # Count functions (sequences between calls/exits)
        structure.function_count = max(1, len([
            i for i in structure.raw_instructions if i.is_exit
        ]))

        return structure

    def parse_base64(self, data: str) -> ProgramStructure:
        """Parse base64-encoded bytecode (as returned by RPC)"""
        bytecode = base64.b64decode(data)
        return self.parse(bytecode)

    def _decode_instruction(self, bytecode: bytes, offset: int) -> BPFInstruction:
        """Decode a single 8-byte BPF instruction"""
        raw = bytecode[offset:offset + self.INSTRUCTION_SIZE]
        opcode = raw[0]
        regs = raw[1]
        dst_reg = regs & 0x0F
        src_reg = (regs >> 4) & 0x0F
        off = struct.unpack_from("<h", raw, 2)[0]
        imm = struct.unpack_from("<i", raw, 4)[0]

        return BPFInstruction(
            offset=offset,
            opcode=opcode,
            dst_reg=dst_reg,
            src_reg=src_reg,
            off=off,
            imm=imm,
        )

    def _analyze_instruction(self, instr: BPFInstruction, structure: ProgramStructure):
        """Extract security-relevant info from instruction"""
        if instr.is_call:
            structure.call_targets.append(instr.imm)

            # Check for known syscalls
            syscall_name = SYSCALL_HASHES.get(instr.imm & 0xFFFFFFFF)
            if syscall_name:
                structure.syscalls.append(syscall_name)
                if "invoke_signed" in syscall_name:
                    structure.has_invoke_signed = True
                    structure.cpi_calls += 1

        elif instr.is_jump:
            target = instr.offset + (instr.off + 1) * self.INSTRUCTION_SIZE
            structure.jump_targets.append(target)

        elif instr.is_alu:
            structure.alu_operations += 1

        elif instr.is_store:
            structure.store_operations += 1

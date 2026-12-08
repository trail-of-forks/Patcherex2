from __future__ import annotations

from typing import Self, final, override

from patcherex2.components.disassembler import Disassembler, Instruction
from patcherex2.components.disassembler.capstone_api import create_capstone


@final
class Capstone(Disassembler):
    """Disassemble instructions with Capstone for a selected architecture and mode."""

    def __init__(self, arch: int, mode: int) -> None:
        self.cs = create_capstone(arch, mode)

    @override
    def disassemble(self: Self, input: bytes, base: int = 0, **kwargs) -> list[Instruction]:
        cs_insns = self.cs.disasm(input, base)
        result: list[Instruction] = []
        for insn in cs_insns:
            result.append(
                Instruction(
                    address=insn.address,
                    size=insn.size,
                    mnemonic=insn.mnemonic,
                    op_str=insn.op_str,
                )
            )
        return result

from __future__ import annotations

from typing import final, override

import capstone

from .disassembler import Disassembler, Instruction


@final
class Capstone(Disassembler):
    def __init__(self, arch: int, mode: int) -> None:
        self.cs = capstone.Cs(arch, mode)

    @override
    def disassemble(self, input: bytes, base: int = 0, **kwargs) -> list[Instruction]:
        return [
            Instruction(
                address=insn.address,
                size=insn.size,
                mnemonic=insn.mnemonic,
                op_str=insn.op_str,
            )
            for insn in self.cs.disasm(input, base)
        ]

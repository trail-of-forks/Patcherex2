from __future__ import annotations

from typing import final, override

import capstone

from .disassembler import Disassembler, Instruction


@final
class CapstoneArm(Disassembler):
    def __init__(self, p) -> None:
        self.p = p
        self.cs_arm = capstone.Cs(
            capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM + capstone.CS_MODE_LITTLE_ENDIAN
        )
        self.cs_thumb = capstone.Cs(
            capstone.CS_ARCH_ARM,
            capstone.CS_MODE_THUMB + capstone.CS_MODE_LITTLE_ENDIAN,
        )

    @override
    def disassemble(
        self, input: bytes, base: int = 0, is_thumb: bool = False, **kwargs
    ) -> list[Instruction]:
        cs = self.cs_thumb if is_thumb else self.cs_arm
        return [
            Instruction(
                address=insn.address,
                size=insn.size,
                mnemonic=insn.mnemonic,
                op_str=insn.op_str,
            )
            for insn in cs.disasm(input, base)
        ]

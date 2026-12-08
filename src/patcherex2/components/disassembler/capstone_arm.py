from __future__ import annotations

from typing import Self, final, override

import capstone

from patcherex2.components.disassembler import Disassembler, Instruction
from patcherex2.components.disassembler.capstone_api import create_capstone


@final
class CapstoneArm(Disassembler):
    """Disassemble ARM and Thumb instructions with Capstone."""

    def __init__(self) -> None:
        self.cs_arm = create_capstone(
            capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM + capstone.CS_MODE_LITTLE_ENDIAN
        )
        self.cs_thumb = create_capstone(
            capstone.CS_ARCH_ARM,
            capstone.CS_MODE_THUMB + capstone.CS_MODE_LITTLE_ENDIAN,
        )

    @override
    def disassemble(
        self: Self, input: bytes, base: int = 0, is_thumb: bool = False, **kwargs
    ) -> list[Instruction]:
        cs = self.cs_thumb if is_thumb else self.cs_arm
        cs_insns = cs.disasm(input, base)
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

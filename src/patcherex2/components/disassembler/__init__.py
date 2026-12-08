from __future__ import annotations

from abc import abstractmethod
from dataclasses import dataclass
from typing import Protocol, Self, final, override, runtime_checkable


@final
@dataclass(frozen=True)
class Instruction:
    """A decoded instruction at its target address, with its size in bytes."""

    address: int
    size: int
    mnemonic: str
    op_str: str

    @override
    def __str__(self: Self) -> str:
        return f"{self.mnemonic} {self.op_str}"


@runtime_checkable
class Disassembler(Protocol):
    """Structural interface implemented by every disassembler backend."""

    @abstractmethod
    def disassemble(self: Self, input: bytes, base: int = 0, **kwargs) -> list[Instruction]:
        """Decode the input bytes starting at the supplied base address."""
        ...

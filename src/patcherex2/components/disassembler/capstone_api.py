from abc import abstractmethod
from collections.abc import Iterable
from typing import Protocol, Self, cast

import capstone


class CapstoneInstruction(Protocol):
    """The address, size, and assembly text of a decoded Capstone instruction."""

    @property
    @abstractmethod
    def address(self: Self) -> int: ...

    @property
    @abstractmethod
    def size(self: Self) -> int: ...

    @property
    @abstractmethod
    def mnemonic(self: Self) -> str: ...

    @property
    @abstractmethod
    def op_str(self: Self) -> str: ...


class CapstoneApi(Protocol):
    """The Capstone operations used by our disassemblers."""

    syntax: int

    @abstractmethod
    def disasm(self: Self, code: bytes, offset: int, /) -> Iterable[CapstoneInstruction]: ...


def create_capstone(arch: int, mode: int) -> CapstoneApi:
    """Adapt Capstone's dynamically typed native binding to our consumed API."""
    return cast(CapstoneApi, capstone.Cs(arch, mode))

from __future__ import annotations

import enum
from abc import ABC, abstractmethod
from collections.abc import Collection, Iterable, Iterator, ValuesView
from typing import Self, cast, final, override

from pydantic import ConfigDict, Field, NonNegativeInt, PositiveInt

from patcherex2.models import PatcherexModel


class Block(PatcherexModel, ABC):
    """A contiguous file or memory extent tracked by the allocator."""

    model_config = ConfigDict(validate_assignment=True)

    addr: NonNegativeInt
    is_free: bool = True

    @abstractmethod
    def coalesce(self: Self, other: Self) -> bool:
        """Merge an adjacent free extent of the same concrete type if compatible."""

    def __lt__(self: Self, other: Self) -> bool:
        if type(self) is not type(other):
            return NotImplemented
        return self.addr < other.addr

    def _format_extent(self: Self, size: int | None) -> str:
        length = "None" if size is None else hex(size)
        return f"<{type(self).__name__} addr={hex(self.addr)} size={length} is_free={self.is_free}>"


class OpenEndedBlock(Block):
    """An extent that can mark an open end with size=None."""

    size: PositiveInt | None

    @override
    def __repr__(self: Self) -> str:
        return self._format_extent(self.size)

    @override
    def coalesce(self: Self, other: Self) -> bool:
        if type(self) is not type(other):
            return False
        if self.size is None or other.size is None:
            return False
        if self.is_free and other.is_free and self.addr + self.size == other.addr:
            self.size += other.size
            return True
        return False


class FiniteBlock(Block):
    """An extent with a known positive byte count."""

    size: PositiveInt

    @override
    def __repr__(self: Self) -> str:
        return self._format_extent(self.size)

    @override
    def coalesce(self: Self, other: Self) -> bool:
        if type(self) is not type(other):
            return False
        if self.is_free and other.is_free and self.addr + self.size == other.addr:
            self.size += other.size
            return True
        return False


class FileBlock(OpenEndedBlock):
    """A file extent with a positive byte count or an open end (size=None)."""


class MemoryBlock(OpenEndedBlock):
    """A runtime memory extent with a positive byte count or an open end (size=None)."""


@final
class MemoryFlag(enum.IntFlag):
    """Access permissions for a memory allocation."""

    UNDEF = 0
    R = 0x4
    W = 0x2
    X = 0x1
    RW = R | W
    RX = R | X
    RWX = R | W | X

    @classmethod
    def parse(cls: type[Self], value: str) -> Self:
        """Normalize a memory flag or a string such as ``"RX"``."""
        characters: set[str] = set(value.lower())
        if not characters or characters - {"r", "w", "x"}:
            raise ValueError(f"Invalid memory flag {value!r}: expected a subset of 'r', 'w', 'x'")
        result: Self = cls(0)
        if "r" in characters:
            result |= cls.R
        if "w" in characters:
            result |= cls.W
        if "x" in characters:
            result |= cls.X
        return result


class MappedBlock(FiniteBlock):
    """An extent with corresponding file, load, and runtime addresses."""

    file_addr: NonNegativeInt
    load_addr: NonNegativeInt = Field(default_factory=lambda data: data["addr"])
    flag: MemoryFlag = MemoryFlag.RWX

    @override
    def __repr__(self: Self) -> str:
        r = (
            f"<{self.__class__.__name__} file_addr={hex(self.file_addr)} "
            f"addr={hex(self.addr)} size={hex(self.size)} "
            f"is_free={self.is_free} flag={self.flag}"
        )
        if self.load_addr != self.addr:
            r += f" load_addr={hex(self.load_addr)}"
        return r + ">"

    @override
    def coalesce(self: Self, other: Self) -> bool:
        return (
            isinstance(other, MappedBlock)
            and self.flag == other.flag
            and self.file_addr + self.size == other.file_addr
            and self.load_addr + self.size == other.load_addr
            and super().coalesce(other)
        )

    def subrange(self: Self, offset: int, size: int) -> Self:
        """Copy a nonempty slice, advancing all three addresses by the byte offset."""
        if type(offset) is not int or type(size) is not int:
            raise TypeError("Subrange offset and size must be integers")
        if offset < 0 or size <= 0 or offset + size > self.size:
            raise ValueError(
                f"Invalid subrange offset={offset}, size={size} for block of size {self.size}"
            )
        return self.model_copy(
            update={
                "addr": self.addr + offset,
                "file_addr": self.file_addr + offset,
                "load_addr": self.load_addr + offset,
                "size": size,
            }
        )


@final
class BlockStore(Collection[type[Block]]):
    """Typed collections of blocks, partitioned by their concrete type."""

    def __init__(self) -> None:
        self._blocks: dict[type[Block], tuple[Block, ...]] = {}

    @override
    def __contains__(self: Self, key: object) -> bool:
        return key in self._blocks

    @override
    def __iter__(self: Self) -> Iterator[type[Block]]:
        return iter(self._blocks)

    @override
    def __len__(self: Self) -> int:
        return len(self._blocks)

    def __getitem__[BlockT: Block](self: Self, block_type: type[BlockT]) -> tuple[BlockT, ...]:
        return cast(tuple[BlockT, ...], self._blocks.get(block_type, ()))

    def values(self: Self) -> ValuesView[tuple[Block, ...]]:
        return self._blocks.values()

    def add(self: Self, block: Block) -> None:
        block_type = type(block)
        self.replace_all(block_type, (*self[block_type], block))

    def replace[BlockT: Block](self: Self, block: BlockT, replacements: Iterable[BlockT]) -> None:
        """Replace one registered block by identity with extents of its concrete type."""
        block_type = type(block)
        bucket = list(self[block_type])
        for index, current in enumerate(bucket):
            if current is block:
                bucket[index : index + 1] = replacements
                self.replace_all(block_type, bucket)
                return
        raise ValueError(f"Block is not registered: {block!r}")

    def free(self: Self, block: Block) -> None:
        block.is_free = True
        self.replace_all(type(block), self[type(block)])

    def advance_open_end(self: Self, block: OpenEndedBlock, addr: int) -> None:
        """Move an open extent forward and keep its bucket in address order."""
        if block.size is not None or addr < block.addr:
            raise ValueError(f"Cannot advance {block!r} to {addr:#x}")
        block.addr = addr
        self.replace_all(type(block), self[type(block)])

    def replace_all[BlockT: Block](
        self: Self, block_type: type[BlockT], blocks: Iterable[BlockT]
    ) -> None:
        """Install a sorted, coalesced bucket after validating its concrete block types."""
        ordered = list(blocks)
        if any(type(block) is not block_type for block in ordered):
            raise TypeError(f"Expected only {block_type.__name__} blocks")
        ordered.sort()
        merged: list[Block] = []
        for block in ordered:
            if merged and merged[-1].coalesce(block):
                continue
            merged.append(block)
        self._blocks[block_type] = tuple(merged)

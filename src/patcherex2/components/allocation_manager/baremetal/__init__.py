from __future__ import annotations

from collections.abc import Iterable
from typing import Annotated

from pydantic import BeforeValidator

from patcherex2.components.allocation_manager import AllocationManager
from patcherex2.components.allocation_manager.block import FiniteBlock, MemoryFlag
from patcherex2.models import FrozenPatcherexModel


def _normalize_flash_ranges(ranges: Iterable[range]) -> tuple[range, ...]:
    return tuple(_normalize_ranges("unused_flash", ranges))


def _normalize_ram_ranges(ranges: Iterable[range]) -> tuple[range, ...]:
    return tuple(_normalize_ranges("unused_ram", ranges))


type MemoryRanges = tuple[range, ...]


type UnusedFlashRanges = Annotated[MemoryRanges, BeforeValidator(_normalize_flash_ranges)]


type UnusedRamRanges = Annotated[MemoryRanges, BeforeValidator(_normalize_ram_ranges)]


class BareMetalAddressSpace(FrozenPatcherexModel):
    """Caller-authorized, half-open bare-metal memory ranges."""

    unused_flash: UnusedFlashRanges
    unused_ram: UnusedRamRanges


class FlashBlock(FiniteBlock):
    """An allocatable range in bare-metal flash memory."""


class RamBlock(FiniteBlock):
    """An allocatable range in bare-metal RAM."""


def _normalize_ranges(name: str, ranges: Iterable[range]) -> list[range]:
    normalized = list(ranges)
    for current in normalized:
        if not isinstance(current, range):
            raise TypeError(f"{name} entries must be ranges, got {type(current).__name__}")
    normalized.sort(key=lambda item: (item.start, item.stop))
    previous = None
    for current in normalized:
        if current.start < 0:
            raise ValueError(f"{name} ranges must have non-negative addresses: {current!r}")
        if current.step != 1:
            raise ValueError(f"{name} ranges must have a step of 1: {current!r}")
        if current.start >= current.stop:
            raise ValueError(f"{name} ranges must be non-empty: {current!r}")
        if previous is not None and current.start < previous.stop:
            raise ValueError(f"{name} ranges overlap: {previous!r} and {current!r}")
        previous = current
    return normalized


def _validate_flags(flag: MemoryFlag) -> None:
    if flag not in (MemoryFlag.RW, MemoryFlag.RX):
        raise NotImplementedError(f"Unsupported memory flags: {flag!r}")


def _consume_region[B: (FlashBlock, RamBlock)](
    manager: AllocationManager,
    block: B,
    start: int,
    size: int,
) -> None:
    block_type = type(block)
    block_end = block.addr + block.size
    pieces = []
    if block.addr < start:
        pieces.append(block_type(addr=block.addr, size=start - block.addr))
    used_end = start + size
    if used_end < block_end:
        pieces.append(block_type(addr=used_end, size=block_end - used_end))
    manager.blocks.replace(block, pieces)


def _add_regions(
    manager: AllocationManager,
    block_type: type[FlashBlock | RamBlock],
    ranges: Iterable[range],
) -> None:
    for memory_range in ranges:
        manager.add_block(
            block_type(
                addr=memory_range.start,
                size=memory_range.stop - memory_range.start,
            )
        )

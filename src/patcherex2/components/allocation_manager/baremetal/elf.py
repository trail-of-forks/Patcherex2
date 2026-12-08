from __future__ import annotations

from collections.abc import Iterable
from typing import Self, final, override

from pydantic import NonNegativeInt, PositiveInt

from patcherex2.components.allocation_manager import AllocationManager, AllocationRequest
from patcherex2.components.allocation_manager.baremetal import (
    BareMetalAddressSpace,
    FlashBlock,
    RamBlock,
    _add_regions,
    _consume_region,
    _validate_flags,
)
from patcherex2.components.allocation_manager.block import (
    FileBlock,
    MappedBlock,
    MemoryFlag,
)
from patcherex2.components.binary_analyzer import BinaryAnalyzer
from patcherex2.components.image.bare_elf import BareMetalElfImageBackend
from patcherex2.models import FrozenPatcherexModel


@final
class _ElfPlacement(FrozenPatcherexModel):
    """Flash and optional RAM regions selected for an ELF allocation."""

    flash_block: FlashBlock
    ram_block: RamBlock | None
    load_addr: NonNegativeInt
    addr: NonNegativeInt
    size: PositiveInt


@final
class BareMetalElfAllocationManager(AllocationManager[BareMetalElfImageBackend]):
    """Place ELF allocations in caller-specified flash and RAM ranges."""

    def __init__(
        self,
        binary_analyzer: BinaryAnalyzer,
        image: BareMetalElfImageBackend,
        *,
        address_space: BareMetalAddressSpace,
    ) -> None:
        if not isinstance(image, BareMetalElfImageBackend):
            raise TypeError(
                f"BareMetalElfAllocationManager requires BareMetalElfImageBackend, got {type(image).__name__}"
            )
        super().__init__(binary_analyzer=binary_analyzer, image=image)
        _reject_overlaps(
            "unused_flash",
            address_space.unused_flash,
            image.occupied_load_ranges(),
        )
        _reject_overlaps(
            "unused_ram",
            address_space.unused_ram,
            image.occupied_runtime_ranges(),
        )
        self.add_block(FileBlock(addr=image.next_file_offset(), size=None))
        _add_regions(
            self,
            FlashBlock,
            address_space.unused_flash,
        )
        _add_regions(
            self,
            RamBlock,
            address_space.unused_ram,
        )

    @override
    def _extend(self: Self, request: AllocationRequest) -> bool:
        file_block = next(
            (block for block in self.blocks[FileBlock] if block.size is None),
            None,
        )
        if file_block is None:
            return False
        placement = self._find_placement(
            file_block.addr,
            self.image.page_alignment(),
            request,
        )
        if placement is None:
            return False
        file_addr = file_block.addr
        self.blocks.advance_open_end(file_block, file_addr + placement.size)
        _consume_region(self, placement.flash_block, placement.load_addr, placement.size)
        if placement.ram_block is not None:
            _consume_region(self, placement.ram_block, placement.addr, placement.size)
        self._add_new_mapped_block(
            MappedBlock(
                file_addr=file_addr,
                addr=placement.addr,
                size=placement.size,
                flag=request.flag,
                load_addr=placement.load_addr,
            )
        )
        return True

    def _find_placement(
        self: Self,
        file_addr: int,
        page_align: int,
        request: AllocationRequest,
    ) -> _ElfPlacement | None:
        _validate_flags(request.flag)
        ram_blocks = self.blocks[RamBlock] if request.flag == MemoryFlag.RW else [None]
        for flash_block in self.blocks[FlashBlock]:
            load_addr = flash_block.addr + (file_addr - flash_block.addr) % page_align
            flash_available = flash_block.addr + flash_block.size - load_addr
            for ram_block in ram_blocks:
                mem_addr, available = _runtime_candidate(
                    ram_block,
                    file_addr,
                    page_align,
                    load_addr,
                    flash_available,
                )
                block_size = self._mapped_extent_size(mem_addr, request, max_block_size=available)
                if block_size is not None:
                    return _ElfPlacement(
                        flash_block=flash_block,
                        ram_block=ram_block,
                        load_addr=load_addr,
                        addr=mem_addr,
                        size=block_size,
                    )
        return None


def _runtime_candidate(
    ram_block: RamBlock | None,
    file_addr: int,
    page_align: int,
    load_addr: int,
    flash_available: int,
) -> tuple[int, int]:
    if ram_block is None:
        return load_addr, flash_available
    mem_addr = ram_block.addr + (file_addr - ram_block.addr) % page_align
    ram_available = ram_block.addr + ram_block.size - mem_addr
    return mem_addr, min(flash_available, ram_available)


def _reject_overlaps(
    name: str,
    unused: Iterable[range],
    occupied: Iterable[range],
) -> None:
    for free_range in unused:
        for occupied_range in occupied:
            if free_range.start < occupied_range.stop and occupied_range.start < free_range.stop:
                raise ValueError(
                    f"{name} range {free_range!r} overlaps occupied image range {occupied_range!r}"
                )

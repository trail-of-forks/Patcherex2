from __future__ import annotations

from typing import Self, final, override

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
    MappedBlock,
    MemoryFlag,
)
from patcherex2.components.binary_analyzer import BinaryAnalyzer
from patcherex2.components.image.raw import BareMetalRawImageBackend


@final
class BareMetalRawAllocationManager(AllocationManager[BareMetalRawImageBackend]):
    """Place raw image allocations in caller-specified flash and RAM ranges."""

    def __init__(
        self,
        binary_analyzer: BinaryAnalyzer,
        image: BareMetalRawImageBackend,
        *,
        address_space: BareMetalAddressSpace,
    ) -> None:
        if not isinstance(image, BareMetalRawImageBackend):
            raise TypeError(
                f"BareMetalRawAllocationManager requires BareMetalRawImageBackend, got {type(image).__name__}"
            )
        super().__init__(binary_analyzer=binary_analyzer, image=image)
        if any(item.start < image.image_base for item in address_space.unused_flash):
            raise ValueError("unused_flash cannot begin below image_base")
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
        _validate_flags(request.flag)
        ram_blocks = self.blocks[RamBlock] if request.flag == MemoryFlag.RW else [None]
        for flash_block in self.blocks[FlashBlock]:
            for ram_block in ram_blocks:
                mem_addr = flash_block.addr if ram_block is None else ram_block.addr
                available = flash_block.size
                if ram_block is not None:
                    available = min(available, ram_block.size)
                block_size = self._mapped_extent_size(mem_addr, request, max_block_size=available)
                if block_size is None:
                    continue
                self._commit_placement(
                    flash_block,
                    ram_block,
                    mem_addr,
                    block_size,
                    request.flag,
                )
                return True
        return False

    def _commit_placement(
        self: Self,
        flash_block: FlashBlock,
        ram_block: RamBlock | None,
        mem_addr: int,
        block_size: int,
        flag: MemoryFlag,
    ) -> None:
        file_addr = flash_block.addr - self.image.image_base
        _consume_region(self, flash_block, flash_block.addr, block_size)
        if ram_block is not None:
            _consume_region(self, ram_block, mem_addr, block_size)
        self._add_new_mapped_block(
            MappedBlock(
                file_addr=file_addr,
                addr=mem_addr,
                size=block_size,
                flag=flag,
                load_addr=flash_block.addr,
            )
        )

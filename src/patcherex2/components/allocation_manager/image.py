from __future__ import annotations

import logging
from typing import ClassVar, Self, final, override

from patcherex2.components.allocation_manager import AllocationManager, AllocationRequest
from patcherex2.components.allocation_manager.block import FileBlock, MappedBlock, MemoryBlock
from patcherex2.components.binary_analyzer import BinaryAnalyzer
from patcherex2.components.image import ImageBackend

logger = logging.getLogger(__name__)


@final
class ImageDefinedAllocationManager[ImageT: ImageBackend](AllocationManager[ImageT]):
    """Use image-defined free regions and extend the image for new allocations."""

    MIN_MAPPED_BLOCK_SIZE: ClassVar[int] = 0x10000

    def __init__(self, binary_analyzer: BinaryAnalyzer, image: ImageT) -> None:
        super().__init__(binary_analyzer=binary_analyzer, image=image)
        for block in image.initial_allocation_blocks():
            self.add_block(block)

    @override
    def _extend(self: Self, request: AllocationRequest) -> bool:
        page_align = self.image.page_alignment()
        constrained = request.near_addr is not None or request.address_validator is not None
        if constrained and self._extend_in_memory_gap(request, page_align):
            return True
        return self._extend_at_open_end(request, page_align)

    def _extend_in_memory_gap(self: Self, request: AllocationRequest, page_align: int) -> bool:
        # Append at file-end, then choose the closest memory address with the
        # same p_align residue. This avoids alignment padding in the file.
        file_block: FileBlock | None = next(
            (block for block in self.blocks[FileBlock] if block.size is None),
            None,
        )
        if file_block is None:
            return False
        file_addr = max(self.image.file_size, file_block.addr)
        residue = file_addr % page_align
        minimum_memory_address = self.image.minimum_memory_address_for_new_segment(file_addr)

        best, best_metric = None, None
        for mb in self.blocks[MemoryBlock]:
            if mb.size is None or mb.size < request.size:
                continue
            lower_bound = max(
                mb.addr,
                minimum_memory_address if minimum_memory_address is not None else mb.addr,
            )
            first = lower_bound + (residue - lower_bound) % page_align
            last_limit = mb.addr + mb.size - request.size
            last = last_limit - (last_limit - residue) % page_align
            if first > last:
                continue

            reference_addr = first if request.near_addr is None else request.near_addr
            # candidate is the segment start; allocation_addr includes alignment.
            for candidate, allocation_addr in self._iter_candidates_by_distance(
                first,
                last,
                reference_addr,
                page_align,
                request.align,
            ):
                required_size = allocation_addr - candidate + request.size
                if candidate + required_size > mb.addr + mb.size:
                    continue
                metric = mb.size
                if request.near_addr is not None:
                    distance = abs(allocation_addr - request.near_addr)
                    if request.max_dist is not None and distance > request.max_dist:
                        break
                    metric = distance
                validator = request.address_validator
                if validator is not None and not validator(allocation_addr):
                    continue
                if best_metric is None or metric < best_metric:
                    best, best_metric = (mb, mb.addr + mb.size, candidate, required_size), metric
                break
        if best is None:
            return False

        mb, block_end, mem_addr, required_size = best
        available = block_end - mem_addr
        block_size = min(available, max(self.CHUNK, required_size))
        prefix_size = mem_addr - mb.addr
        suffix_addr = mem_addr + block_size
        suffix_size = block_end - suffix_addr
        pieces = []
        if prefix_size > 0:
            mb.size = prefix_size
            pieces.append(mb)
        if suffix_size > 0:
            pieces.append(MemoryBlock(addr=suffix_addr, size=suffix_size))
        self.blocks.replace(mb, pieces)
        self.blocks.advance_open_end(file_block, max(file_block.addr, file_addr + block_size))
        self._add_new_mapped_block(
            MappedBlock(file_addr=file_addr, addr=mem_addr, size=block_size, flag=request.flag)
        )
        logger.debug("new mapped block: file=%#x mem=%#x size=%#x", file_addr, mem_addr, block_size)
        return True

    def _extend_at_open_end(
        self: Self,
        request: AllocationRequest,
        page_align: int,
    ) -> bool:
        # TODO: reuse finite FileBlock entries (inter-segment file slop).
        file_block = next(
            (block for block in self.blocks[FileBlock] if block.size is None),
            None,
        )
        memory_block = next(
            (block for block in self.blocks[MemoryBlock] if block.size is None),
            None,
        )
        if file_block is None or memory_block is None:
            return False

        file_addr = file_block.addr
        mem_addr = memory_block.addr + (file_addr - memory_block.addr) % page_align
        block_size = self._mapped_extent_size(
            mem_addr,
            request,
        )
        if block_size is None:
            return False

        self.blocks.advance_open_end(file_block, file_addr + block_size)
        self.blocks.advance_open_end(memory_block, mem_addr + block_size)
        self._add_new_mapped_block(
            MappedBlock(
                file_addr=file_addr,
                addr=mem_addr,
                size=block_size,
                flag=request.flag,
            )
        )
        return True

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterator
from pprint import pformat
from typing import (
    TYPE_CHECKING,
    ClassVar,
    Protocol,
    Self,
    final,
    runtime_checkable,
)

from pydantic import NonNegativeInt, PositiveInt

from patcherex2.components.allocation_manager.block import (
    Block,
    BlockStore,
    MappedBlock,
    MemoryFlag,
)
from patcherex2.components.image import ImageBackend
from patcherex2.models import FrozenPatcherexModel

if TYPE_CHECKING:
    from patcherex2.components.binary_analyzer import BinaryAnalyzer

logger = logging.getLogger(__name__)


@runtime_checkable
class Allocator(Protocol):
    """Allocation operations consumed by patch construction utilities."""

    new_mapped_blocks: list[MappedBlock]

    @abstractmethod
    def allocate(
        self: Self,
        size: int,
        *,
        flag: MemoryFlag = MemoryFlag.RWX,
        align: int = 1,
        near_addr: int | None = None,
        max_dist: int | None = None,
        address_validator: Callable[[int], bool] | None = None,
    ) -> MappedBlock:
        """Allocate a mapped block satisfying the supplied constraints."""
        ...

    @abstractmethod
    def free(self: Self, block: Block) -> None:
        """Return an allocated block to the allocator."""
        ...


class AllocationRequest(FrozenPatcherexModel):
    """Constraints for one mapped-memory allocation."""

    size: PositiveInt
    flag: MemoryFlag = MemoryFlag.RWX
    align: PositiveInt = 1
    near_addr: NonNegativeInt | None = None
    max_dist: NonNegativeInt | None = None
    address_validator: Callable[[int], bool] | None = None


@final
class _MappedCandidate(FrozenPatcherexModel):
    """A possible placement for an allocation within a mapped block."""

    block: MappedBlock
    address: NonNegativeInt
    metric: NonNegativeInt


class AllocationManager[ImageT: ImageBackend](ABC):
    """Allocate mapped file and memory regions from registered free extents."""

    MIN_MAPPED_BLOCK_SIZE: ClassVar[int] = 0
    CHUNK: ClassVar[int] = 0x10000

    @staticmethod
    def _iter_candidates_by_distance(
        first: int,
        last: int,
        near_addr: int,
        step: int,
        align: int,
    ) -> Iterator[tuple[int, int]]:
        candidate_count = (last - first) // step + 1

        def addresses(index: int) -> tuple[int, int]:
            candidate = first + index * step
            allocation_addr = candidate + (align - candidate % align) % align
            return candidate, allocation_addr

        # Find the first candidate at or above near_addr.
        low, high = 0, candidate_count
        while low < high:
            middle = (low + high) // 2
            if addresses(middle)[1] < near_addr:
                low = middle + 1
            else:
                high = middle

        left, right = low - 1, low
        # Merge candidates on both sides in distance order.
        while left >= 0 and right < candidate_count:
            left_addresses = addresses(left)
            right_addresses = addresses(right)
            if abs(left_addresses[1] - near_addr) <= abs(right_addresses[1] - near_addr):
                yield left_addresses
                left -= 1
            else:
                yield right_addresses
                right += 1
        while left >= 0:
            yield addresses(left)
            left -= 1
        while right < candidate_count:
            yield addresses(right)
            right += 1

    def __init__(
        self,
        *,
        binary_analyzer: BinaryAnalyzer,
        image: ImageT,
    ) -> None:
        self.blocks = BlockStore()
        self.binary_analyzer: BinaryAnalyzer = binary_analyzer
        self._image: ImageT = image
        self.new_mapped_blocks: list[MappedBlock] = []

    @property
    def image(self: Self) -> ImageT:
        return self._image

    def add_block(self: Self, block: Block) -> None:
        self.blocks.add(block)

    def add_free_space(self: Self, addr: int, size: int, flag: str | MemoryFlag = "RX") -> None:
        """`flag` accepts a MemoryFlag or short str ("RX", "rw", "RWX"...)."""
        self.add_block(
            MappedBlock(
                file_addr=self.image.mem_addr_to_file_offset(addr, self.binary_analyzer),
                addr=addr,
                size=size,
                is_free=True,
                flag=flag if isinstance(flag, MemoryFlag) else MemoryFlag.parse(flag),
            )
        )

    def allocate(
        self: Self,
        size: int,
        *,
        flag: MemoryFlag = MemoryFlag.RWX,
        align: int = 1,
        near_addr: int | None = None,
        max_dist: int | None = None,
        address_validator: Callable[[int], bool] | None = None,
    ) -> MappedBlock:
        # near_addr: prefer blocks close to this address.
        # max_dist: reject existing free blocks farther than this; falls
        # through to carving a new LOAD segment in a closer MemoryBlock.
        logger.debug(
            f"allocate size={hex(size)} flag={flag!r} align={hex(align)}"
            + (f" near={hex(near_addr)}" if near_addr is not None else "")
            + (f" max_dist={hex(max_dist)}" if max_dist is not None else "")
        )
        request = AllocationRequest(
            size=size,
            flag=flag,
            align=align,
            near_addr=near_addr,
            max_dist=max_dist,
            address_validator=address_validator,
        )
        created_new_block = False
        while True:
            if block := self._allocate_from_mapped_blocks(request):
                return block
            if created_new_block:
                raise RuntimeError("New mapped block cannot satisfy allocation")
            if not self._extend(request):
                raise MemoryError("Insufficient memory")
            created_new_block = True

    def free[BlockT: Block](self: Self, block: BlockT) -> None:
        self.blocks.free(block)

    def finalize(self: Self) -> None:
        allocated_blocks = [block for block in self.blocks[MappedBlock] if not block.is_free]
        retained_blocks: list[MappedBlock] = []
        for block in self.new_mapped_blocks:
            block_end = block.addr + block.size
            used_end = max(
                (
                    min(mapped.addr + mapped.size, block_end)
                    for mapped in allocated_blocks
                    if mapped.addr < block_end and mapped.addr + mapped.size > block.addr
                ),
                default=block.addr,
            )
            if used_end < block_end:
                self._discard_free_mapped_range(used_end, block_end)
            if used_end > block.addr:
                block.size = used_end - block.addr
                retained_blocks.append(block)

        self.new_mapped_blocks = retained_blocks
        for block in self.new_mapped_blocks:
            self.image.file_size = max(self.image.file_size, block.file_addr + block.size)
        logger.debug(f"finalized blocks:\n{pformat(list(self.blocks.values()))}")
        logger.debug(f"new mapped blocks:\n{pformat(self.new_mapped_blocks)}")

    @abstractmethod
    def _extend(self: Self, request: AllocationRequest) -> bool:
        """Register a new mapped extent that can satisfy the request."""

    def _add_new_mapped_block(self: Self, block: MappedBlock) -> None:
        # Coalescing may enlarge the registered block. Track only the new extent.
        self.new_mapped_blocks.append(block.model_copy())
        self.add_block(block)

    def _allocate_from_mapped_blocks(self: Self, request: AllocationRequest) -> MappedBlock | None:
        candidate = self._select_mapped_candidate(request)
        if candidate is None:
            return None
        return self._claim_mapped_range(
            candidate.block,
            candidate.address,
            request.size,
        )

    def _select_mapped_candidate(self: Self, request: AllocationRequest) -> _MappedCandidate | None:
        # near_addr ranks candidates; max_dist rejects distant ones.
        # address_validator applies constraints that distance cannot express.
        best: _MappedCandidate | None = None
        for block in self.blocks[MappedBlock]:
            if not (
                block.is_free
                and block.size >= request.size
                and block.flag & request.flag == request.flag
            ):
                continue
            # Inclusive aligned range that can hold the request.
            first = block.addr + (request.align - block.addr % request.align) % request.align
            last_limit = block.addr + block.size - request.size
            last = last_limit - last_limit % request.align
            if first > last:
                continue

            # Without near_addr, scan upward from the first valid address.
            allocation_addr = self._first_valid_address(
                first,
                last,
                request,
            )
            if allocation_addr is None:
                continue
            metric = (
                block.size
                if request.near_addr is None
                else abs(allocation_addr - request.near_addr)
            )
            if best is None or metric < best.metric:
                best = _MappedCandidate(
                    block=block,
                    address=allocation_addr,
                    metric=metric,
                )
        return best

    def _first_valid_address(
        self: Self,
        first: int,
        last: int,
        request: AllocationRequest,
    ) -> int | None:
        reference_addr = first if request.near_addr is None else request.near_addr
        for _, candidate_addr in self._iter_candidates_by_distance(
            first,
            last,
            reference_addr,
            request.align,
            request.align,
        ):
            if request.near_addr is not None:
                distance = abs(candidate_addr - request.near_addr)
                if request.max_dist is not None and distance > request.max_dist:
                    break
            validator = request.address_validator
            if validator is None or validator(candidate_addr):
                return candidate_addr
        return None

    def _claim_mapped_range(
        self: Self,
        free_block: MappedBlock,
        allocation_addr: int,
        size: int,
    ) -> MappedBlock:
        offset = allocation_addr - free_block.addr
        allocated = free_block.subrange(offset, size)
        allocated.is_free = False
        pieces = []
        if offset:
            pieces.append(free_block.subrange(0, offset))
        pieces.append(allocated)
        end = offset + size
        if end < free_block.size:
            pieces.append(free_block.subrange(end, free_block.size - end))
        self.blocks.replace(free_block, pieces)
        return allocated

    def _mapped_extent_size(
        self: Self,
        mem_addr: int,
        request: AllocationRequest,
        max_block_size: int | None = None,
    ) -> int | None:
        if max_block_size is not None and max_block_size <= 0:
            return None
        first = mem_addr + (request.align - mem_addr % request.align) % request.align
        reference_addr = first if request.near_addr is None else request.near_addr
        last_feasible = None
        if max_block_size is not None:
            last_limit = mem_addr + max_block_size - request.size
            last_feasible = last_limit - last_limit % request.align
            if first > last_feasible:
                return None

        # Finite distance limits define the complete search range. Otherwise,
        # bound arbitrary validator calls around the closest feasible address.
        search_center = reference_addr
        if last_feasible is not None and request.max_dist is None:
            search_center = min(max(search_center, first), last_feasible)
        if request.near_addr is not None and request.max_dist is not None:
            search_lower = request.near_addr - request.max_dist
            search_upper = request.near_addr + request.max_dist
        else:
            search_lower = search_center - self.CHUNK
            search_upper = max(first, search_center) + self.CHUNK
        search_start = max(first, search_lower)
        search_start += (request.align - search_start % request.align) % request.align
        search_end = max(first, search_upper)
        search_end -= search_end % request.align
        if last_feasible is not None:
            search_end = min(search_end, last_feasible)
        if search_start > search_end:
            if request.near_addr is not None and request.max_dist is not None:
                return None
            upper_candidate = search_start
            search_start = max(first, search_end)
            search_end = upper_candidate

        search_ranges = [(search_start, search_end)]
        if request.max_dist is None and search_start > first:
            fallback_end = first + self.CHUNK
            fallback_end -= fallback_end % request.align
            if last_feasible is not None:
                fallback_end = min(fallback_end, last_feasible)
            search_ranges.append((first, fallback_end))

        for range_start, range_end in search_ranges:
            for _, allocation_addr in self._iter_candidates_by_distance(
                range_start,
                range_end,
                reference_addr,
                request.align,
                request.align,
            ):
                if request.near_addr is not None:
                    distance = abs(allocation_addr - request.near_addr)
                    if request.max_dist is not None and distance > request.max_dist:
                        break
                validator = request.address_validator
                if validator is not None and not validator(allocation_addr):
                    continue
                required_size = allocation_addr - mem_addr + request.size
                if max_block_size is not None and required_size > max_block_size:
                    continue
                block_size = max(
                    self.MIN_MAPPED_BLOCK_SIZE,
                    required_size,
                )
                if max_block_size is not None:
                    block_size = min(block_size, max_block_size)
                return block_size
        return None

    def _discard_free_mapped_range(self: Self, start: int, end: int) -> None:
        remaining: list[MappedBlock] = []
        for block in self.blocks[MappedBlock]:
            block_end = block.addr + block.size
            if not block.is_free or block_end <= start or block.addr >= end:
                remaining.append(block)
                continue
            if block.addr < start:
                remaining.append(block.subrange(0, start - block.addr))
            if block_end > end:
                remaining.append(block.subrange(end - block.addr, block_end - end))
        self.blocks.replace_all(MappedBlock, remaining)

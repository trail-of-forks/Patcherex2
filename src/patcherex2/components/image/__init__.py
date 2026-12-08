from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from collections.abc import Iterable
from typing import TYPE_CHECKING, Self, final

from pydantic import NonNegativeInt

from patcherex2.models import FrozenPatcherexModel

if TYPE_CHECKING:
    from patcherex2.components.allocation_manager import AllocationManager
    from patcherex2.components.allocation_manager.block import Block
    from patcherex2.components.binary_analyzer import BinaryAnalyzer

logger = logging.getLogger(__name__)


@final
class FileUpdate(FrozenPatcherexModel):
    """A staged replacement at a file offset."""

    offset: NonNegativeInt
    content: bytes


class ImageBackend(ABC):
    """Abstract interface for reading, modifying, and emitting an image."""

    @final
    @staticmethod
    def _merge_file_updates(
        offset: int,
        new_content: bytes,
        overlapping_updates: list[FileUpdate],
    ) -> FileUpdate:
        new_end = offset + len(new_content)
        merged_start = min([offset] + [update.offset for update in overlapping_updates])
        merged_end = max(
            [new_end] + [update.offset + len(update.content) for update in overlapping_updates]
        )
        merged_content = bytearray(merged_end - merged_start)
        for update in overlapping_updates:
            start = update.offset - merged_start
            end = start + len(update.content)
            merged_content[start:end] = update.content
        start = offset - merged_start
        merged_content[start : start + len(new_content)] = new_content
        return FileUpdate(offset=merged_start, content=bytes(merged_content))

    def __init__(self, binary_path: str, *, file_size: int) -> None:
        if not isinstance(file_size, int) or file_size < 0:
            raise ValueError("file_size must be non-negative")
        self.binary_path: str = binary_path
        self.file_size: int = file_size
        self.file_updates: list[FileUpdate] = []

    @property
    @abstractmethod
    def is_position_independent(self: Self) -> bool:
        """Whether addresses in the image may change at load time."""

    @abstractmethod
    def finalize(
        self: Self,
        allocation_manager: AllocationManager,
        binary_analyzer: BinaryAnalyzer,
    ) -> None:
        """Finalize image metadata after all patches have been applied."""

    @abstractmethod
    def save_binary(self: Self, filename: str | None = None) -> None:
        """Write the finalized image to disk."""

    @abstractmethod
    def get_binary_content(self: Self, offset: int, size: int) -> bytes:
        """Read image bytes with staged updates overlaid."""

    @abstractmethod
    def page_alignment(self: Self) -> int:
        """Return the alignment required for newly mapped image data."""

    def mem_addr_to_file_offset(self: Self, addr: int, binary_analyzer: BinaryAnalyzer) -> int:
        """Map an address to its file offset using the session analyzer."""
        return binary_analyzer.mem_addr_to_file_offset(addr)

    def initial_allocation_blocks(self: Self) -> Iterable[Block]:
        """Return the mapped regions and free extents described by this image."""
        return ()

    def update_binary_content(self: Self, offset: int, new_content: bytes) -> None:
        """Stage bytes for replacement at a file-relative offset."""
        logger.debug(
            "Updating offset %s with content (%d bytes) %s",
            hex(offset),
            len(new_content),
            new_content.hex(),
        )
        self._record_file_update(offset, new_content)

    def append_to_binary_content(self: Self, new_content: bytes) -> None:
        """Append bytes to the file-backed image."""
        self.update_binary_content(self.file_size, new_content)

    def minimum_memory_address_for_new_segment(self: Self, file_offset: int) -> int | None:
        return None

    @final
    def _record_file_update(self: Self, offset: int, new_content: bytes) -> None:
        if offset < 0:
            raise ValueError(f"Cannot update a negative file offset: {offset}")
        new_content = bytes(new_content)
        if not new_content:
            return

        new_end = offset + len(new_content)
        retained_updates: list[FileUpdate] = []
        overlapping_updates: list[FileUpdate] = []
        for update in self.file_updates:
            old_start = update.offset
            old_content = update.content
            old_end = old_start + len(old_content)
            if offset >= old_end or old_start >= new_end:
                retained_updates.append(update)
                continue

            overlap_start = max(offset, old_start)
            overlap_end = min(new_end, old_end)
            new_slice = new_content[overlap_start - offset : overlap_end - offset]
            old_slice = old_content[overlap_start - old_start : overlap_end - old_start]
            if new_slice != old_slice:
                raise ValueError(
                    f"Cannot update file interval [{hex(offset)}, {hex(new_end)}) "
                    f"because it conflicts with a previous update interval "
                    f"[{hex(old_start)}, {hex(old_end)})"
                )
            overlapping_updates.append(update)

        if overlapping_updates:
            update = self._merge_file_updates(offset, new_content, overlapping_updates)
        else:
            update = FileUpdate(offset=offset, content=new_content)

        retained_updates.append(update)
        retained_updates.sort(key=lambda item: item.offset)
        self.file_updates = retained_updates
        self.file_size = max(self.file_size, new_end)

    def _read_size(self: Self, offset: int, size: int) -> int:
        if offset < 0:
            raise ValueError(f"Cannot read a negative file offset: {offset}")
        if size < 0:
            raise ValueError(f"Cannot read a negative size: {size}")
        return min(size, max(0, self.file_size - offset))

    @final
    def _overlay_file_updates(self: Self, offset: int, original_content: bytes) -> bytes:
        content = bytearray(original_content)
        read_end = offset + len(content)
        for update in self.file_updates:
            update_start = update.offset
            update_end = update_start + len(update.content)
            overlap_start = max(offset, update_start)
            overlap_end = min(read_end, update_end)
            if overlap_start >= overlap_end:
                continue
            content[overlap_start - offset : overlap_end - offset] = update.content[
                overlap_start - update_start : overlap_end - update_start
            ]
        return bytes(content)

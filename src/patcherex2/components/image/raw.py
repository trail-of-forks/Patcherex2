from __future__ import annotations

from typing import Annotated, Self, override

from pydantic import Field, NonNegativeInt

from patcherex2.components.allocation_manager import AllocationManager
from patcherex2.components.binary_analyzer import BinaryAnalyzer
from patcherex2.components.image import ImageBackend
from patcherex2.models import FrozenPatcherexModel


class RawImageBackend(ImageBackend):
    """Backend for an unstructured byte-for-byte image."""

    def __init__(self, binary_path: str) -> None:
        with open(binary_path, "rb") as f:
            self._original = f.read()
        super().__init__(binary_path, file_size=len(self._original))

    @property
    @override
    def is_position_independent(self: Self) -> bool:
        return False

    @override
    def finalize(
        self: Self, allocation_manager: AllocationManager, binary_analyzer: BinaryAnalyzer
    ) -> None:
        """Raw images have no metadata to finalize."""

    @override
    def save_binary(self: Self, filename: str | None = None) -> None:
        if filename is None:
            filename = f"{self.binary_path}.patched"
        with open(filename, "wb") as f:
            f.write(self._original)
            for update in self.file_updates:
                f.seek(update.offset)
                f.write(update.content)

    @override
    def get_binary_content(self: Self, offset: int, size: int) -> bytes:
        read_size = self._read_size(offset, size)
        original_content = self._original[offset : offset + read_size].ljust(read_size, b"\x00")
        return self._overlay_file_updates(offset, original_content)

    @override
    def page_alignment(self: Self) -> int:
        return 0x1000


class BareMetalRawImageBackend(RawImageBackend):
    """Linear raw image with an explicit load base and extension fill value."""

    def __init__(
        self,
        binary_path: str,
        *,
        image_base: int,
        fill_byte: int = 0xFF,
    ) -> None:
        if not isinstance(image_base, int) or image_base < 0:
            raise ValueError("image_base must be a non-negative integer")
        if not isinstance(fill_byte, int) or not 0 <= fill_byte <= 0xFF:
            raise ValueError("fill_byte must be between 0x00 and 0xff")
        self.image_base = image_base
        self.fill_byte = fill_byte
        super().__init__(binary_path)

    @override
    def save_binary(self: Self, filename: str | None = None) -> None:
        if filename is None:
            filename = f"{self.binary_path}.patched"
        content = bytearray(self._original)
        if len(content) < self.file_size:
            content.extend(bytes([self.fill_byte]) * (self.file_size - len(content)))
        for update in self.file_updates:
            start = update.offset
            content[start : start + len(update.content)] = update.content
        with open(filename, "wb") as file_handle:
            file_handle.write(content)


class BareMetalRawImageConfig(FrozenPatcherexModel):
    """File mapping and extension policy for a bare-metal raw image."""

    image_base: NonNegativeInt
    fill_byte: Annotated[NonNegativeInt, Field(le=0xFF)] = 0xFF

    def build(self: Self, binary_path: str) -> BareMetalRawImageBackend:
        """Build an image using this validated mapping and fill policy."""
        return BareMetalRawImageBackend(
            binary_path, image_base=self.image_base, fill_byte=self.fill_byte
        )

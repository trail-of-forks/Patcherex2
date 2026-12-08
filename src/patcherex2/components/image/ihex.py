from __future__ import annotations

import io
from typing import Self, cast, override

import intelhex

from patcherex2.components.allocation_manager import AllocationManager
from patcherex2.components.binary_analyzer import BinaryAnalyzer
from patcherex2.components.image import ImageBackend


class IHexImageBackend(ImageBackend):
    """Backend for an Intel HEX image."""

    def __init__(self, binary_path: str) -> None:
        self._ihex = intelhex.IntelHex(binary_path)
        super().__init__(binary_path, file_size=cast(int, self._ihex.maxaddr()) + 1)

    @property
    @override
    def is_position_independent(self: Self) -> bool:
        return False

    @override
    def mem_addr_to_file_offset(self: Self, addr: int, binary_analyzer: BinaryAnalyzer) -> int:
        """Intel HEX updates use logical addresses."""
        return addr

    @override
    def finalize(
        self: Self, allocation_manager: AllocationManager, binary_analyzer: BinaryAnalyzer
    ) -> None:
        """Intel HEX updates require no separate metadata finalization."""

    @override
    def save_binary(self: Self, filename: str | None = None) -> None:
        for update in self.file_updates:
            self._ihex.puts(update.offset, update.content)
        if filename is None:
            filename = f"{self.binary_path}.patched"
        sio = io.StringIO()
        self._ihex.write_hex_file(sio, byte_count=0x20)
        final_content = sio.getvalue()
        sio.close()
        entry_point = ""
        final = ""
        for line in final_content.splitlines():
            if line.startswith(":04000005"):
                entry_point = line
            elif line == ":00000001FF":
                final += entry_point + "\n"
                final += line + "\n"
            else:
                final += line + "\n"

        with open(filename, "w") as f:
            f.write(final)

    @override
    def get_binary_content(self: Self, offset: int, size: int) -> bytes:
        read_size = self._read_size(offset, size)
        if read_size == 0:
            return b""
        original_content = bytes(self._ihex.tobinarray(start=offset, size=read_size))
        return self._overlay_file_updates(offset, original_content)

    @override
    def page_alignment(self: Self) -> int:
        return 0x1000

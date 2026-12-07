from __future__ import annotations

from typing import override

from patcherex2.components.image import ImageBackend


class RawImageBackend(ImageBackend):
    def __init__(self, p, binary_path: str) -> None:
        super().__init__(p, binary_path)
        with open(binary_path, "rb") as f:
            self._original = f.read()
        self.file_size = len(self._original)

    @override
    def _init_memory_analysis(self) -> None:
        pass

    @override
    def finalize(self) -> None:
        pass

    @override
    def save_binary(self, filename: str | None = None) -> None:
        if filename is None:
            filename = f"{self.binary_path}.patched"
        with open(filename, "wb") as f:
            f.write(self._original)
            for update in self.file_updates:
                f.seek(update["offset"])
                f.write(update["content"])

    @override
    def get_binary_content(self, offset: int, size: int) -> bytes:
        read_size = self._read_size(offset, size)
        original_content = self._original[offset : offset + read_size].ljust(
            read_size, b"\x00"
        )
        return self._overlay_file_updates(offset, original_content)

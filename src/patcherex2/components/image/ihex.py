from __future__ import annotations

import io
from typing import override

import intelhex

from patcherex2.components.image import ImageBackend


class IHexImageBackend(ImageBackend):
    def __init__(self, p, binary_path: str) -> None:
        super().__init__(p, binary_path)
        self._ihex = intelhex.IntelHex(binary_path)
        self.file_size = self._ihex.maxaddr() + 1

    @override
    def _init_memory_analysis(self) -> None:
        pass

    @override
    def finalize(self) -> None:
        pass

    @override
    def mem_addr_to_file_offset(self, addr: int) -> int:
        # IHex updates use logical addresses, not text-file byte offsets.
        return addr

    @override
    def save_binary(self, filename: str | None = None) -> None:
        for update in self.file_updates:
            self._ihex.puts(update["offset"], update["content"])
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
    def get_binary_content(self, offset: int, size: int) -> bytes:
        read_size = self._read_size(offset, size)
        if read_size == 0:
            return b""
        original_content = bytes(self._ihex.tobinarray(start=offset, size=read_size))
        return self._overlay_file_updates(offset, original_content)

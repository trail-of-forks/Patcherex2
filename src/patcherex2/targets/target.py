from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, final

if TYPE_CHECKING:
    from patcherex2.components.allocation_managers.allocation_manager import (
        AllocationManager,
    )
    from patcherex2.components.archinfo.base import ArchInfo
    from patcherex2.components.assemblers.assembler import Assembler
    from patcherex2.components.binary_analyzers.binary_analyzer import BinaryAnalyzer
    from patcherex2.components.binfmt_tools.binfmt_tool import BinFmtTool
    from patcherex2.components.compilers.compiler import Compiler
    from patcherex2.components.disassemblers.disassembler import Disassembler
    from patcherex2.components.utils.utils import Utils


class Target(ABC):
    target_classes = []

    def __init__(self, p, binary_path):
        self.binary_path = binary_path
        self.p = p

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        # dedup so importlib.reload doesn't double-register
        if cls not in cls.target_classes:
            cls.target_classes.append(cls)

    @staticmethod
    @abstractmethod
    def detect_target(binary_path: str) -> bool:
        """Return whether this target should be selected automatically for the binary."""

    @classmethod
    @final
    def detect(cls, p, binary_path: str) -> Target:
        """Construct the first registered target that recognizes the binary."""
        for target_class in cls.target_classes:
            if target_class.detect_target(binary_path):
                return target_class(p, binary_path)
        raise ValueError(f"Unknown target for binary {binary_path!r}")

    @abstractmethod
    def get_assembler(self, assembler: str | None) -> Assembler: ...

    @abstractmethod
    def get_disassembler(self, disassembler: str | None) -> Disassembler: ...

    @abstractmethod
    def get_compiler(self, compiler: str | None) -> Compiler: ...

    @abstractmethod
    def get_binary_analyzer(self, binary_analyzer: str | None) -> BinaryAnalyzer: ...

    @abstractmethod
    def get_allocation_manager(
        self, allocation_manager: str | None
    ) -> AllocationManager: ...

    @abstractmethod
    def get_binfmt_tool(self, binfmt_tool: str | None) -> BinFmtTool: ...

    @abstractmethod
    def get_utils(self, utils: str | None) -> Utils: ...

    @abstractmethod
    def get_archinfo(self, archinfo: str | None) -> ArchInfo: ...

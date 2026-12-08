from __future__ import annotations

import logging
from collections.abc import Generator
from contextlib import ExitStack, contextmanager
from os import PathLike
from pathlib import Path
from typing import ClassVar, Self, final

from patcherex2.components.allocation_manager import AllocationManager
from patcherex2.components.arch import ArchitectureInfo
from patcherex2.components.assembler import Assembler, AssemblyBackend
from patcherex2.components.binary_analyzer import BinaryAnalyzer
from patcherex2.components.compiler import Compiler
from patcherex2.components.disassembler import Disassembler
from patcherex2.components.image import ImageBackend
from patcherex2.components.load_model import LoadModel
from patcherex2.components.symbol_resolver import SymbolResolver
from patcherex2.components.utils.utils import Utils
from patcherex2.patch import Patch
from patcherex2.targets.builder import BuiltComponents, ComponentBuilder
from patcherex2.targets.target import TargetConfig, TargetDefinition

logging.Logger.manager.loggerDict["patcherex"] = logging.Logger.manager.loggerDict["patcherex2"]
logger = logging.getLogger(__name__)


@final
class PatchSession[ImageT: ImageBackend]:
    """A binary-patching unit assembled from injected components.

    Use :meth:`load_binary` when components must be constructed. Directly
    instantiated sessions are pure consumers and own none of their dependencies.
    """

    COMPONENT_BUILDER: ClassVar[ComponentBuilder] = ComponentBuilder()

    @staticmethod
    @contextmanager
    def load_binary[LoadImageT: ImageBackend](
        binary_path: str | PathLike[str],
        target: TargetDefinition[LoadImageT],
        config: TargetConfig[LoadImageT] | None = None,
        *,
        binary_analyzer: BinaryAnalyzer | None = None,
        assembly_backend: AssemblyBackend | None = None,
        compiler: Compiler | None = None,
    ) -> Generator[PatchSession[LoadImageT]]:
        """Yield a session and close all session-owned resources afterward.

        Injected implementations are borrowed. In particular, this supports an
        analyzer backed by an application the caller already has open without
        transferring ownership of that application's lifetime to Patcherex2.
        """
        binary_path = Path(binary_path)
        with ExitStack() as resource_stack:
            yield PatchSession.from_build_components(
                binary_path,
                target,
                PatchSession.COMPONENT_BUILDER.build(
                    binary_path,
                    target,
                    config or TargetConfig(),
                    resource_stack=resource_stack,
                    binary_analyzer=binary_analyzer,
                    assembly_backend=assembly_backend,
                    compiler=compiler,
                ),
            )

    @staticmethod
    def from_build_components[BuiltImageT: ImageBackend](
        binary_path: Path,
        target: TargetDefinition[BuiltImageT],
        components: BuiltComponents[BuiltImageT],
    ) -> PatchSession[BuiltImageT]:
        return PatchSession(
            binary_path=binary_path,
            target=target,
            archinfo=components.archinfo,
            binary_analyzer=components.binary_analyzer,
            image=components.image,
            allocation_manager=components.allocation_manager,
            symbol_resolver=components.symbol_resolver,
            assembler=components.assembler,
            disassembler=components.disassembler,
            compiler=components.compiler,
            utils=components.utils,
            load_model=components.load_model,
        )

    def __init__(
        self,
        *,
        binary_path: Path,
        target: TargetDefinition[ImageT],
        archinfo: ArchitectureInfo,
        binary_analyzer: BinaryAnalyzer,
        image: ImageT,
        allocation_manager: AllocationManager[ImageT],
        symbol_resolver: SymbolResolver,
        assembler: Assembler,
        disassembler: Disassembler,
        compiler: Compiler,
        utils: Utils,
        load_model: LoadModel | None,
    ) -> None:
        """Initialize a session from an already-constructed component graph.

        Args:
            binary_path: Path of the binary to patch.
            target: Target declaration governing the component graph.
            archinfo: Static architecture information.
            binary_analyzer: Binary analysis implementation.
            image: Image reading and rewriting implementation.
            allocation_manager: Patch storage allocator.
            symbol_resolver: Existing and patch-added symbol resolver.
            assembler: Symbol-resolving assembler.
            disassembler: Machine-code disassembler.
            compiler: Source compiler.
            utils: Architecture-aware patching operations.
            load_model: Optional runtime materialization policy.
        """
        self.binary_path: Path = binary_path
        self.target: TargetDefinition[ImageT] = target
        self.patches: list[Patch] = []
        self.archinfo: ArchitectureInfo = archinfo
        self.binary_analyzer: BinaryAnalyzer = binary_analyzer
        self.image: ImageT = image
        self.allocation_manager: AllocationManager[ImageT] = allocation_manager
        self.symbol_resolver: SymbolResolver = symbol_resolver
        self.assembler: Assembler = assembler
        self.disassembler: Disassembler = disassembler
        self.compiler: Compiler = compiler
        self.utils: Utils = utils
        self.load_model: LoadModel | None = load_model

    @property
    def added_functions(self: Self) -> list[str]:
        """Addresses of functions added during this session."""
        return self.utils.added_functions

    @property
    def symbols(self: Self) -> dict[str, int]:
        """Symbols registered by patches in this session."""
        return self.symbol_resolver.patch_symbols

    def apply_patches(self: Self) -> None:
        """Apply all queued patches and finalize the output image."""
        logger.debug("Applying patches: %s", self.patches)
        for patch in self.patches:
            patch.apply(self)
        if self.load_model is not None:
            self.load_model.prepare(self)
        self.image.finalize(
            self.allocation_manager,
            self.binary_analyzer,
        )

    def save_binary(self: Self, filename: str | None = None) -> None:
        """Save the patched binary, by default to ``<filename>.patched``."""
        self.image.save_binary(filename)

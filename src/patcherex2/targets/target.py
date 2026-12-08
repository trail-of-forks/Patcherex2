from __future__ import annotations

from abc import abstractmethod
from collections.abc import Mapping
from contextlib import AbstractContextManager
from typing import (
    Annotated,
    Protocol,
    Self,
    runtime_checkable,
)

from pydantic import Field, SkipValidation, model_validator

from patcherex2.components.allocation_manager import AllocationManager, Allocator
from patcherex2.components.arch import ArchitectureInfo
from patcherex2.components.assembler import Assembler
from patcherex2.components.binary_analyzer import BinaryAnalyzer
from patcherex2.components.compiler import Compiler
from patcherex2.components.disassembler import Disassembler
from patcherex2.components.image import ImageBackend
from patcherex2.components.load_model import LoadModel
from patcherex2.components.symbol_resolver import SymbolResolver
from patcherex2.components.utils.utils import Utils
from patcherex2.models import FrozenPatcherexModel

type AnalyzerResult = BinaryAnalyzer | AbstractContextManager[BinaryAnalyzer]


class AssemblerBuilder(Protocol):
    """Construct an assembler from its runtime dependency."""

    @abstractmethod
    def __call__(self: Self, symbol_resolver: SymbolResolver, /) -> Assembler: ...


class CompilerBuilder(Protocol):
    """Construct a compiler from the materialized component graph."""

    @abstractmethod
    def __call__(
        self: Self,
        *,
        architecture: ArchitectureInfo,
        image: ImageBackend,
        symbol_resolver: SymbolResolver,
        assembler: Assembler,
        disassembler: Disassembler,
    ) -> Compiler: ...


class DisassemblerBuilder(Protocol):
    """Construct a disassembler."""

    @abstractmethod
    def __call__(self: Self) -> Disassembler: ...


class UtilsBuilder(Protocol):
    """Construct utilities from the materialized component graph."""

    @abstractmethod
    def __call__(
        self: Self,
        *,
        architecture: ArchitectureInfo,
        assembler: Assembler,
        disassembler: Disassembler,
        compiler: Compiler,
        binary_analyzer: BinaryAnalyzer,
        allocation_manager: Allocator,
        image: ImageBackend,
    ) -> Utils: ...


@runtime_checkable
class ImageBackendBuilder[ImageT: ImageBackend](Protocol):
    """Construct an image backend without additional configuration."""

    @abstractmethod
    def __call__(self: Self, binary_path: str, /) -> ImageT: ...


@runtime_checkable
class AllocationManagerBuilder[ImageT: ImageBackend](Protocol):
    """Construct an allocation manager without additional configuration."""

    @abstractmethod
    def __call__(
        self: Self, binary_analyzer: BinaryAnalyzer, image: ImageT, /
    ) -> AllocationManager[ImageT]: ...


@runtime_checkable
class BinaryAnalyzerBuilder(Protocol):
    """Construct a binary analyzer without additional configuration."""

    @abstractmethod
    def __call__(self: Self, binary_path: str, image: ImageBackend, /) -> AnalyzerResult: ...


class LoadModelBuilder(Protocol):
    """Construct a load model from target-specific configuration."""

    @abstractmethod
    def __call__(self: Self) -> LoadModel: ...


class ComponentFactory[Builder](FrozenPatcherexModel):
    """Named implementations available for one component role."""

    role: Annotated[str, Field(min_length=1)]
    default: Annotated[str, Field(min_length=1)]
    choices: Mapping[str, SkipValidation[Builder]]

    @model_validator(mode="after")
    def validate_default(self: Self) -> Self:
        if self.default not in self.choices:
            raise ValueError(
                f"Default {self.role} {self.default!r} is not one of {', '.join(sorted(self.choices))}"
            )
        return self

    def select(self: Self, selected: str | None) -> Builder:
        """Return the selected component builder."""
        name = self.default if selected is None else selected
        try:
            return self.choices[name]
        except KeyError as error:
            available = ", ".join(sorted(self.choices))
            raise ValueError(f"Unsupported {self.role} {name!r}; available: {available}") from error


class ArchitectureProfile(FrozenPatcherexModel):
    """Architecture-dependent component declarations."""

    name: Annotated[str, Field(min_length=1)]
    info: ArchitectureInfo
    assembler: ComponentFactory[AssemblerBuilder]
    compiler: ComponentFactory[CompilerBuilder]
    disassembler: ComponentFactory[DisassemblerBuilder]
    utilities: ComponentFactory[UtilsBuilder]


class ImageProfile[ImageT: ImageBackend](FrozenPatcherexModel):
    """Image rewriting and allocation policy for a concrete file format."""

    name: Annotated[str, Field(min_length=1)]
    backend: ComponentFactory[ImageBackendBuilder[ImageT]]
    allocator: ComponentFactory[AllocationManagerBuilder[ImageT]]


class RuntimeProfile(FrozenPatcherexModel):
    """Optional policy describing how the image is materialized in memory."""

    name: Annotated[str, Field(min_length=1)]
    load_model: ComponentFactory[LoadModelBuilder]


class TargetDefinition[ImageT: ImageBackend](FrozenPatcherexModel):
    """Immutable composition of architecture, image, analysis, and runtime."""

    name: Annotated[str, Field(min_length=1)]
    architecture: ArchitectureProfile
    image: ImageProfile[ImageT]
    analyzer: ComponentFactory[BinaryAnalyzerBuilder]
    runtime: RuntimeProfile | None = None


class ComponentSelections(FrozenPatcherexModel):
    """Optional implementation selections; profile defaults fill omitted fields."""

    assembler: str | None = None
    compiler: str | None = None
    disassembler: str | None = None
    binary_analyzer: str | None = None
    image: str | None = None
    allocation_manager: str | None = None
    utilities: str | None = None
    load_model: str | None = None


class ComponentOverrides[ImageT: ImageBackend](FrozenPatcherexModel):
    """Configured builders and policies supplied by the caller.

    Bind configuration in a typed constructor or closure before assembling the
    graph. Builders receive only their declared runtime dependencies.
    """

    binary_analyzer: BinaryAnalyzerBuilder | None = None
    image: ImageBackendBuilder[ImageT] | None = None
    allocation_manager: AllocationManagerBuilder[ImageT] | None = None
    load_model: LoadModel | None = None


class TargetConfig[ImageT: ImageBackend](FrozenPatcherexModel):
    """Typed configuration used while materializing a target declaration."""

    selections: ComponentSelections = Field(default_factory=ComponentSelections)
    overrides: ComponentOverrides[ImageT] = Field(default_factory=ComponentOverrides)

    @model_validator(mode="after")
    def reject_conflicting_selections(self: Self) -> Self:
        """Do not silently discard a selection when the role is overridden."""
        pairs = (
            ("image", self.selections.image, self.overrides.image),
            (
                "binary_analyzer",
                self.selections.binary_analyzer,
                self.overrides.binary_analyzer,
            ),
            (
                "allocation_manager",
                self.selections.allocation_manager,
                self.overrides.allocation_manager,
            ),
            ("load_model", self.selections.load_model, self.overrides.load_model),
        )
        for role, selection, override in pairs:
            if selection is not None and override is not None:
                raise ValueError(f"Specify either a {role} selection or an override, not both")
        return self

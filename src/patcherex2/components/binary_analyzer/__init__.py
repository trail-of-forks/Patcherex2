from __future__ import annotations

import logging
from abc import abstractmethod
from collections.abc import Iterator
from typing import Annotated, Protocol, Self, final, runtime_checkable

from pydantic import BeforeValidator, Field, NonNegativeInt, PositiveInt, model_validator

from patcherex2.components.binary_analyzer.symbol import MappedSymbol, Symbol
from patcherex2.models import FrozenPatcherexModel

logger = logging.getLogger(__name__)


class UnknownInstructionModeError(RuntimeError):
    """Raised when an instruction's architecture mode cannot be determined."""


@final
class BasicBlock(FrozenPatcherexModel):
    """A contiguous basic block reported by a binary analyzer."""

    start: NonNegativeInt
    size: PositiveInt
    instruction_addrs: Annotated[
        tuple[NonNegativeInt, ...],
        Field(min_length=1),
        BeforeValidator(tuple),
    ]

    @property
    def end(self: Self) -> int:
        return self.start + self.size

    @model_validator(mode="after")
    def validate_layout(self: Self) -> Self:
        """Ensure instruction addresses are ordered and inside the block."""
        if self.instruction_addrs != tuple(sorted(set(self.instruction_addrs))):
            raise ValueError("basic block instruction addresses must be unique and sorted")
        if any(address < self.start or address >= self.end for address in self.instruction_addrs):
            raise ValueError("basic block instruction addresses must lie within its bounds")
        return self


@final
class FunctionInfo(FrozenPatcherexModel):
    """Address and extent of a function reported by a binary analyzer."""

    addr: NonNegativeInt
    size: NonNegativeInt

    @property
    def end(self: Self) -> int:
        return self.addr + self.size


@runtime_checkable
class BinaryAnalyzer(Protocol):
    """Structural interface implemented by every binary analyzer backend.

    Addresses crossing this interface are *normalized*: relative to the image base for position-
    independent binaries, absolute otherwise. Backends translate to and from their own address
    space with :meth:`normalize_addr` / :meth:`denormalize_addr`.
    """

    @property
    @abstractmethod
    def load_base(self: Self) -> int:
        """Base address the binary is mapped at by the underlying analyzer."""
        ...

    @abstractmethod
    def normalize_addr(self: Self, addr: int) -> int:
        """Convert an analyzer address to a normalized address."""
        ...

    @abstractmethod
    def denormalize_addr(self: Self, addr: int) -> int:
        """Convert a normalized address to an analyzer address."""
        ...

    @abstractmethod
    def mem_addr_to_file_offset(self: Self, addr: int) -> int:
        """Map a normalized memory address to its offset in the binary file."""
        ...

    @abstractmethod
    def get_basic_block(self: Self, addr: int) -> BasicBlock:
        """Return the normalized basic block containing ``addr``."""
        ...

    @abstractmethod
    def get_instr_bytes_at(self: Self, addr: int, num_instr: int = 1) -> bytes | None:
        """Return the raw bytes of ``num_instr`` instructions starting at ``addr``.

        ``None`` is returned when no instruction is found at ``addr``.
        """
        ...

    @abstractmethod
    def get_unused_funcs(self: Self) -> list[FunctionInfo]:
        """Return normalized functions with no references to them."""
        ...

    @abstractmethod
    def iter_symbols(self: Self) -> Iterator[Symbol]:
        """Yield every symbol the analyzer knows about, code and data alike.

        This reports *facts*, not policy. A backend yields what it found and
        does not decide what is usable, nor which of two same-named symbols
        wins; that is settled once in :meth:`get_all_symbols` so backends
        cannot drift from one another.

        Specifically, a backend should:

        - yield data symbols as well as functions, so patch code can reference
          an existing global by ``extern``;
        - yield an :class:`ExternalSymbol` for anything whose definition lives
          outside this binary, rather than passing on an address its own
          analysis invented to anchor the name;
        - mark a :class:`MappedSymbol` as a stub when its address is a
          trampoline forwarding to the thing named;
        - apply any instruction-set encoding to code addresses, so they are
          usable branch targets, and never to data;
        - report names verbatim, including ones no consumer can reference --
          filtering those is the caller's job, via
          :attr:`Symbol.is_asm_usable` and :attr:`Symbol.is_c_usable`.
        """
        ...

    @abstractmethod
    def get_function(self: Self, name_or_addr: int | str) -> FunctionInfo | None:
        """Return the normalized function named or containing the input, if any."""
        ...

    @abstractmethod
    def is_thumb(self: Self, addr: int) -> bool:
        """Whether ``addr`` holds Thumb-mode code (always false off ARM)."""
        ...

    @abstractmethod
    def get_all_symbols(self: Self) -> dict[str, MappedSymbol]:
        """Return the symbols a patch can resolve a reference to, by name.

        Only :class:`MappedSymbol` appears: a name with no address cannot resolve a reference, and
        offering one would hand out a placeholder. The symbol itself is returned rather than just
        its address so a caller can tell a trampoline from a definition.

        A name may legitimately be reported more than once -- typically a trampoline alongside what
        it forwards to. Where the addresses agree the duplicate is redundant; where they differ,
        the non-stub wins, since that is where the thing named actually lives. A name with two non-
        stub addresses is genuinely ambiguous, so it is dropped rather than resolved arbitrarily,
        and a patch referring to it will fail to resolve instead of silently reaching the wrong one.
        """
        best: dict[str, MappedSymbol] = {}
        ambiguous: set[str] = set()
        for symbol in self.iter_symbols():
            if not isinstance(symbol, MappedSymbol):
                continue

            existing = best.get(symbol.name)
            if existing is None or (existing.is_stub and not symbol.is_stub):
                best[symbol.name] = symbol
                ambiguous.discard(symbol.name)
            elif existing.is_stub == symbol.is_stub and existing.addr != symbol.addr:
                ambiguous.add(symbol.name)
        for name in ambiguous:
            logger.warning(
                "symbol %r has more than one address and no way to choose "
                "between them; patches cannot reference it by name",
                name,
            )
            del best[name]
        return best

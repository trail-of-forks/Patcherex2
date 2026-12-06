from __future__ import annotations

from abc import abstractmethod
from collections.abc import Iterator
from typing import Protocol, runtime_checkable

from patcherex2.components.binary_analyzers.symbol import MappedSymbol, Symbol


class UnknownInstructionModeError(RuntimeError):
    """Raised when an instruction's architecture mode cannot be determined."""


@runtime_checkable
class BinaryAnalyzer(Protocol):
    """Structural interface implemented by every binary analyzer backend.

    Addresses crossing this interface are *normalized*: relative to the image
    base for position-independent binaries, absolute otherwise. Backends
    translate to and from their own address space with
    :meth:`normalize_addr` / :meth:`denormalize_addr`.
    """

    @property
    @abstractmethod
    def load_base(self) -> int:
        """Base address the binary is mapped at by the underlying analyzer."""
        ...

    @abstractmethod
    def normalize_addr(self, addr: int) -> int:
        """Convert an analyzer address to a normalized address."""
        ...

    @abstractmethod
    def denormalize_addr(self, addr: int) -> int:
        """Convert a normalized address to an analyzer address."""
        ...

    @abstractmethod
    def mem_addr_to_file_offset(self, addr: int) -> int:
        """Map a normalized memory address to its offset in the binary file."""
        ...

    @abstractmethod
    def get_basic_block(self, addr: int) -> dict[str, int | list[int]]:
        """Return the basic block containing ``addr``.

        The returned mapping has keys ``start``, ``end``, ``size`` and
        ``instruction_addrs``, with all addresses normalized.
        """
        ...

    @abstractmethod
    def get_instr_bytes_at(self, addr: int, num_instr: int = 1) -> bytes | None:
        """Return the raw bytes of ``num_instr`` instructions starting at ``addr``.

        ``None`` is returned when no instruction is found at ``addr``.
        """
        ...

    @abstractmethod
    def get_unused_funcs(self) -> list[dict[str, int]]:
        """Return functions with no references to them, as ``addr``/``size`` dicts."""
        ...

    @abstractmethod
    def iter_symbols(self) -> Iterator[Symbol]:
        """Yield named symbols, including unresolved external references."""
        ...

    def get_all_symbols(self) -> dict[str, MappedSymbol]:
        """Resolve each name to a unique definition or, failing that, a unique stub."""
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
        return {name: symbol for name, symbol in best.items() if name not in ambiguous}

    @abstractmethod
    def get_function(self, name_or_addr: int | str) -> dict[str, int] | None:
        """Return the function named or containing ``name_or_addr``, if any.

        The returned mapping has keys ``addr`` and ``size``; ``None`` is
        returned when no such function exists.
        """
        ...

    @abstractmethod
    def is_thumb(self, addr: int) -> bool:
        """Whether ``addr`` holds Thumb-mode code (always false off ARM)."""
        ...


def symbol_addresses(analyzer: BinaryAnalyzer) -> dict[str, int]:
    """Return resolved addresses for assembly and linking."""
    return {name: symbol.addr for name, symbol in analyzer.get_all_symbols().items()}

from dataclasses import dataclass
from typing import final


@dataclass(frozen=True)
class Symbol:
    """A name reported by a binary analyzer."""

    name: str


@final
@dataclass(frozen=True)
class MappedSymbol(Symbol):
    """A symbol with a normalized image address, optionally a forwarding stub."""

    addr: int
    is_stub: bool = False


@final
@dataclass(frozen=True)
class ExternalSymbol(Symbol):
    """A reference whose definition is outside the image."""

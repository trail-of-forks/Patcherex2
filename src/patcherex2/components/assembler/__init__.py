from __future__ import annotations

import abc
import logging
import re
from collections.abc import Mapping
from typing import Protocol, final

from patcherex2.components.symbol_resolver import SymbolResolver

logger = logging.getLogger(__name__)

SYMBOL_PLACEHOLDER = re.compile(r"(?<!<)<([^<>\s]+)>(?!>)")


class UnresolvedSymbolError(ValueError):
    """Raised when patch assembly references a symbol with no known address."""


class AssemblyBackend(Protocol):
    """Architecture-specific machine-code assembly."""

    @abc.abstractmethod
    def assemble(self, code: str, base: int = 0, *, is_thumb: bool = False) -> bytes:
        """Assemble resolved source into machine code at ``base``."""
        raise NotImplementedError()


@final
class Assembler:
    """Resolve patch symbols before delegating to an assembly backend."""

    def __init__(
        self, symbol_resolver: SymbolResolver, backend: AssemblyBackend
    ) -> None:
        self.symbol_resolver: SymbolResolver = symbol_resolver
        self.backend: AssemblyBackend = backend

    def resolve_symbols(
        self, code: str, symbols: Mapping[str, int] | None = None
    ) -> str:
        """Replace angle-bracketed symbol references with hexadecimal addresses."""
        names = set(SYMBOL_PLACEHOLDER.findall(code))
        if not names:
            return code
        addresses = self.symbol_resolver.resolve(symbols)
        missing = names - addresses.keys()
        if missing:
            references = ", ".join(f"<{name}>" for name in sorted(missing))
            raise UnresolvedSymbolError(
                f"Unknown assembly symbols: {references}. Supply their addresses in symbols=."
            )
        return SYMBOL_PLACEHOLDER.sub(lambda match: hex(addresses[match[1]]), code)

    def assemble(
        self,
        code: str,
        base: int = 0,
        symbols: Mapping[str, int] | None = None,
        *,
        is_thumb: bool = False,
    ) -> bytes:
        """Resolve symbols and assemble source at ``base``."""
        if code == "":
            return b""
        if symbols is None:
            symbols = {}
        logger.debug(f"Assembling `{code}` at {hex(base)}")
        code = self.resolve_symbols(code, symbols=symbols)
        return self.backend.assemble(code, base=base, is_thumb=is_thumb)

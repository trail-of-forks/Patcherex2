import logging
import re
from abc import ABC, abstractmethod
from typing import final

from patcherex2.components.binary_analyzers.binary_analyzer import symbol_addresses

logger = logging.getLogger(__name__)


SYMBOL_PLACEHOLDER = re.compile(r"(?<!<)<([^<>\s]+)>(?!>)")


class UnresolvedSymbolError(ValueError):
    """Raised when patch assembly references a symbol with no known address."""


class Assembler(ABC):
    """Resolve patch symbols and assemble source with a target-specific backend."""

    def __init__(self, p) -> None:
        self.p = p

    @final
    def resolve_symbols(self, code: str, symbols: dict[str, int] | None = None) -> str:
        """Replace angle-bracketed symbol references with hexadecimal addresses."""
        names = set(SYMBOL_PLACEHOLDER.findall(code))
        if not names:
            return code
        if not hasattr(self, "_binary_symbols_cache"):
            self._binary_symbols_cache = symbol_addresses(self.p.binary_analyzer)
        addresses = {**self.p.symbols, **self._binary_symbols_cache, **(symbols or {})}
        missing = names - addresses.keys()
        if missing:
            references = ", ".join(f"<{name}>" for name in sorted(missing))
            raise UnresolvedSymbolError(
                f"Unknown assembly symbols: {references}. Supply their addresses in symbols=."
            )
        return SYMBOL_PLACEHOLDER.sub(lambda match: hex(addresses[match[1]]), code)

    @abstractmethod
    def _assemble(self, code: str, base: int = 0, **kwargs) -> bytes:
        """Encode the resolved assembly source as machine code."""

    def _pre_assemble_hook(self, code: str, base: int = 0) -> str:
        return code

    @final
    def assemble(
        self, code: str, base: int = 0, symbols: dict[str, int] | None = None, **kwargs
    ) -> bytes:
        if code == "":
            return b""
        if symbols is None:
            symbols = {}
        logger.debug(f"Assembling `{code}` at {hex(base)}")
        code = self.resolve_symbols(code, symbols=symbols)
        code = self._pre_assemble_hook(code, base=base)

        return self._assemble(code, base=base, **kwargs)

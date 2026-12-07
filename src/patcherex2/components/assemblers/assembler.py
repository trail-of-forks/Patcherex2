import logging
import re

from patcherex2.components.binary_analyzers.binary_analyzer import symbol_addresses

logger = logging.getLogger(__name__)


SYMBOL_PLACEHOLDER = re.compile(r"(?<!<)<([^<>\s]+)>(?!>)")


class UnresolvedSymbolError(ValueError):
    """Raised when patch assembly references a symbol with no known address."""


class Assembler:
    def __init__(self, p) -> None:
        self.p = p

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

    def _assemble(self, code: str, base=0, **kwargs) -> bytes:
        raise NotImplementedError()

    def _pre_assemble_hook(self, code: str, base=0) -> str:
        return code

    def assemble(self, code: str, base=0, symbols=None, **kwargs) -> bytes:
        if code == "":
            return b""
        if symbols is None:
            symbols = {}
        logger.debug(f"Assembling `{code}` at {hex(base)}")
        code = self.resolve_symbols(code, symbols=symbols)
        code = self._pre_assemble_hook(code, base=base)

        return self._assemble(code, base=base, **kwargs)

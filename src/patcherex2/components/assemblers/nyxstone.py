from __future__ import annotations

import logging
from typing import final, override

from .assembler import Assembler

logger = logging.getLogger(__name__)


@final
class Nyxstone(Assembler):
    def __init__(
        self, p, target_triple: str, cpu: str = "", features: str = ""
    ) -> None:
        super().__init__(p)
        try:
            import nyxstone
        except ModuleNotFoundError as error:
            if error.name != "nyxstone":
                raise
            raise ModuleNotFoundError(
                "Install 'patcherex2[nyxstone]' to use the Nyxstone backend.",
                name="nyxstone",
            ) from error

        self.target_triple = target_triple
        self.cpu = cpu
        self.features = features
        self.ns = nyxstone.Nyxstone(target_triple, cpu, features)

    @override
    def _assemble(self, code: str, base: int = 0, **kwargs) -> bytes:
        symbols = {}
        if self.target_triple == "riscv32":
            for line in code.splitlines():
                line = line.strip()
                if line.startswith(("j ", "jal ", "call ", "tail ")):
                    parts = line.split(" ")
                    if len(parts) == 2 and not parts[1].startswith("__patcherex_"):
                        addr = int(parts[1], 0)
                        code = code.replace(line, f"{parts[0]} __patcherex_{hex(addr)}")
                        symbols[f"__patcherex_{hex(addr)}"] = addr
        try:
            binary = self.ns.assemble(code, base, symbols)
            logger.debug(f"Assembled bytes: {bytes(binary).hex()}")
            return bytes(binary)
        except Exception as e:
            raise ValueError(
                f'Failed to assemble: """\n{code}\n"""\nat base: {hex(base)}'
            ) from e

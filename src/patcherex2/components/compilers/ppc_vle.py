import logging
import os
from typing import final, override

from patcherex2.components.assets import DEFAULT_ASSET_RESOLVER
from patcherex2.components.command_runner import DEFAULT_COMMAND_RUNNER, CommandRunner
from patcherex2.components.compilers.compiler import Compiler

logger = logging.getLogger(__name__)


@final
class PpcVle(Compiler):
    @override
    def __init__(
        self, p, *, command_runner: CommandRunner = DEFAULT_COMMAND_RUNNER
    ) -> None:
        super().__init__(p, command_runner=command_runner)
        self.assets_path = DEFAULT_ASSET_RESOLVER.resolve("ppc_vle")
        self._compiler = os.path.join(self.assets_path, "powerpc-eabivle-gcc")
        self._linker = os.path.join(self.assets_path, "powerpc-eabivle-ld")
        self._compiler_flags = ["-mno-vle"]

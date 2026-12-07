from __future__ import annotations

import logging
from typing import override

from patcherex2.components.command_runner import DEFAULT_COMMAND_RUNNER, CommandRunner
from patcherex2.components.compilers.compiler import Compiler

logger = logging.getLogger(__name__)


class Clang(Compiler):
    @override
    def __init__(
        self,
        p,
        clang_version=15,
        compiler_flags: list[str] | None = None,
        *,
        command_runner: CommandRunner = DEFAULT_COMMAND_RUNNER,
    ) -> None:
        super().__init__(p, command_runner=command_runner)
        self.preserve_none = clang_version >= 19
        if compiler_flags is None:
            compiler_flags = []
        self._compiler = f"clang-{clang_version}"
        self._linker = f"ld.lld-{clang_version}"
        self._compiler_flags = compiler_flags

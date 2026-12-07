from __future__ import annotations

import logging
from typing import Any

from .targets import Target

logging.Logger.manager.loggerDict["patcherex"] = logging.Logger.manager.loggerDict[
    "patcherex2"
]
logger = logging.getLogger(__name__)


class Patcherex:
    """
    The main class of the library. This is how you are intended to interact with patches.
    """

    def __init__(
        self,
        binary_path: str,
        target_cls: type[Target] | None = None,
        target_opts: dict[str, str] | None = None,
        components_opts: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        """
        Constructor.

        :param binary_path: The path of the binary to patch.
        :param target_cls: Specified architecture class to use, otherwise it is automatically detected, defaults to None
        :param target_opts: Options to specify components for the target, defaults to None
        :param components_opts: Options for configuring each component for the target, defaults to None
        """
        if target_opts is None:
            target_opts = {}
        if components_opts is None:
            components_opts = {}
        self.binary_path = binary_path
        if target_cls is None:
            self.target = Target.detect(self, binary_path)
        else:
            self.target = target_cls(self, binary_path)

        self.symbols = {}
        self.sypy_info = {"patcherex_added_functions": []}
        self.patches = []

        def opts(name: str) -> dict[str, Any]:
            return components_opts.get(name) or {}

        self.assembler = self.target.get_assembler(
            target_opts.get("assembler"), **opts("assembler")
        )
        self.disassembler = self.target.get_disassembler(
            target_opts.get("disassembler"), **opts("disassembler")
        )
        self.compiler = self.target.get_compiler(
            target_opts.get("compiler"), **opts("compiler")
        )
        self.binary_analyzer = self.target.get_binary_analyzer(
            target_opts.get("binary_analyzer"), **opts("binary_analyzer")
        )
        self.allocation_manager = self.target.get_allocation_manager(
            target_opts.get("allocation_manager"), **opts("allocation_manager")
        )
        self.binfmt_tool = self.target.get_binfmt_tool(
            target_opts.get("binfmt_tool"), **opts("binfmt_tool")
        )
        self.utils = self.target.get_utils(target_opts.get("utils"), **opts("utils"))
        self.archinfo = self.target.get_archinfo(
            target_opts.get("archinfo"), **opts("archinfo")
        )

    def shutdown(self):
        """
        Required when using Ghidra (which spawns a JVM via pyghidra).
        Calls .shutdown() on every component that defines it.
        """
        for component in (
            "assembler",
            "disassembler",
            "compiler",
            "binary_analyzer",
            "allocation_manager",
            "binfmt_tool",
            "utils",
            "archinfo",
        ):
            obj = getattr(self, component, None)
            if obj is not None and hasattr(obj, "shutdown"):
                obj.shutdown()

    def apply_patches(self) -> None:
        """
        Applies all added patches to the binary. Call this when you have added all the patches you want.
        """
        logger.debug(f"Applying patches: {self.patches}")
        for patch in self.patches:
            patch.apply(self)
        self.binfmt_tool.finalize()

    def save_binary(self, filename: str | None = None) -> None:
        """
        Save the patched binary to a file.

        :param filename: Name of file to save to, defaults to '<filename>.patched'
        """
        self.binfmt_tool.save_binary(filename)

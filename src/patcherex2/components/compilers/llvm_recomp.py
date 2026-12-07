from __future__ import annotations

import json
import logging
import os
import subprocess
import tempfile
from typing import Literal, override

import cle
from elftools.elf.elffile import ELFFile

from patcherex2.components.assets import DEFAULT_ASSET_RESOLVER
from patcherex2.components.binary_analyzer import symbol_addresses
from patcherex2.components.command_runner import DEFAULT_COMMAND_RUNNER, CommandRunner
from patcherex2.components.compilers.clang import Clang

logger = logging.getLogger(__name__)


class LLVMRecomp(Clang):
    @override
    def __init__(
        self,
        p,
        clang_version=15,
        compiler_flags: list[str] | None = None,
        *,
        command_runner: CommandRunner = DEFAULT_COMMAND_RUNNER,
    ) -> None:
        super().__init__(
            p, clang_version, compiler_flags, command_runner=command_runner
        )
        self._clang_version = clang_version
        self._assets_path = DEFAULT_ASSET_RESOLVER.resolve("llvm_recomp")

    @override
    def compile(
        self,
        code: str,
        base=0,
        symbols: dict[str, int] | None = None,
        extra_compiler_flags: list[str] | None = None,
        is_thumb=False,
        *,
        extension: Literal[".c", ".ll"] = ".c",
        **kwargs,
    ) -> bytes:
        if symbols is None:
            symbols = {}
        if extra_compiler_flags is None:
            extra_compiler_flags = []
        if extension not in (".c", ".ll"):
            raise ValueError(
                f"Unsupported source extension {extension!r}, expected '.c' or '.ll'"
            )
        if extension == ".c" and self.p.binfmt_tool.is_position_independent:
            code = self._NON_PREEMPTIBLE_SOURCE_HEADER + code
        llc_relocation_flag = (
            "-relocation-model=pic"
            if self.p.binfmt_tool.is_position_independent
            else "-relocation-model=static"
        )
        with tempfile.TemporaryDirectory() as td:
            # source file
            with open(os.path.join(td, f"input{extension}"), "w") as f:
                f.write(code)

            librecomp_path = os.path.join(self._assets_path, "libRecompiler.so")

            # Normalize input to textual IR.
            try:
                args = (
                    [self._compiler]
                    + self._compiler_flags
                    + self.pic_compiler_flags()
                    + extra_compiler_flags
                    + [
                        "-Wno-incompatible-library-redeclaration",
                        "-S",
                        "-w",
                        "-emit-llvm",
                        "-g",
                        "-o",
                        os.path.join(td, "code.ll"),
                        os.path.join(td, f"input{extension}"),
                        "-I/usr/lib/clang/15/include",
                    ]
                )
                self.command_runner.run(args)
            except subprocess.CalledProcessError as e:
                logger.error(e.stderr.decode("utf-8"))
                raise

            # ll --force-dso-local --> ll
            if kwargs.get("dso_local_fix"):
                try:
                    args = [
                        f"opt-{self._clang_version}",
                        f"-load-pass-plugin={librecomp_path}",
                        "-passes=force-dso-local",
                        "-S",
                        os.path.join(td, "code.ll"),
                        "-o",
                        os.path.join(td, "code.ll"),
                    ]
                    self.command_runner.run(args)
                except subprocess.CalledProcessError as e:
                    logger.error(e.stderr.decode("utf-8"))
                    raise

            # ll -> o
            if kwargs.get("stacklayout"):
                with open(os.path.join(td, "stacklayout.json"), "w") as f:
                    json.dump(kwargs["stacklayout"], f)
                try:
                    args = [
                        f"llc-{self._clang_version}",
                        "-stop-before=prologepilog",
                        os.path.join(td, "code.ll"),
                        "-o",
                        os.path.join(td, "code.mir"),
                        llc_relocation_flag,
                    ]
                    self.command_runner.run(args)
                except subprocess.CalledProcessError as e:
                    logger.error(e.stderr.decode("utf-8"))
                    raise
                try:
                    args = [
                        f"llc-{self._clang_version}",
                        "-load",
                        librecomp_path,
                        "-run-pass=updated-prologepilog",
                        f"-stkloc={os.path.join(td, 'stacklayout.json')}",
                        "-o",
                        os.path.join(td, "code.2.mir"),
                        os.path.join(td, "code.mir"),
                        llc_relocation_flag,
                    ]
                    self.command_runner.run(args)
                except subprocess.CalledProcessError as e:
                    logger.error(e.stderr.decode("utf-8"))
                    raise
                try:
                    args = [
                        f"llc-{self._clang_version}",
                        "-start-after=prologepilog",
                        "-o",
                        os.path.join(td, "obj.o"),
                        os.path.join(td, "code.2.mir"),
                        llc_relocation_flag,
                        "--filetype=obj",
                    ]
                    self.command_runner.run(args)
                except subprocess.CalledProcessError as e:
                    logger.error(e.stderr.decode("utf-8"))
                    raise
            else:
                try:
                    args = [
                        f"llc-{self._clang_version}",
                        "-o",
                        os.path.join(td, "obj.o"),
                        os.path.join(td, "code.ll"),
                        llc_relocation_flag,
                        "--filetype=obj",
                    ]
                    self.command_runner.run(args)
                except subprocess.CalledProcessError as e:
                    logger.error(e.stderr.decode("utf-8"))
                    raise

            # linker script
            _symbols = {}
            _symbols.update(self.p.symbols)
            _symbols.update(symbol_addresses(self.p.binary_analyzer))
            _symbols.update(symbols)

            with open(os.path.join(td, "obj.o"), "rb") as f:
                elf = ELFFile(f)
                self.check_got_relocations(elf, set(_symbols))
                self.check_object_arch(elf)
                linker_script_rodata_sections = " ".join(
                    [
                        f". = ALIGN({section['sh_addralign']}); *({section.name})"
                        for section in elf.iter_sections()
                        if section.name.startswith(".rodata")
                    ]
                )

                # automatically add symbols like off_deadbeef, dword_deadbeef, etc.
                for sym in elf.get_section_by_name(".symtab").iter_symbols():
                    if (
                        sym.entry.st_shndx == "SHN_UNDEF"
                        and sym.name
                        and "_" in sym.name
                    ):
                        try:
                            _, addr = sym.name.split("_", 1)
                            addr = int(addr, 16)
                            if sym.name not in _symbols:
                                _symbols[sym.name] = addr
                        except ValueError:
                            pass
            linker_script_symbols = self._linker_symbol_assignments(_symbols)

            linker_script = f"SECTIONS {{ .patcherex2 : SUBALIGN(0) {{ . = {hex(base)}; *(.text) {linker_script_rodata_sections} {linker_script_symbols} }} }}"
            with open(os.path.join(td, "linker.ld"), "w") as f:
                f.write(linker_script)

            # link object file
            try:
                args = [self._linker] + [
                    "-relocatable",
                    os.path.join(td, "obj.o"),
                    "-T",
                    os.path.join(td, "linker.ld"),
                    "-o",
                    os.path.join(td, "obj_linked.o"),
                ]
                self.command_runner.run(args)
            except subprocess.CalledProcessError as e:
                logger.error(e.stderr.decode("utf-8"))
                raise
            with open(os.path.join(td, "obj_linked.o"), "rb") as f:
                self.check_undefined_symbols(ELFFile(f))

            # extract compiled code
            ld = cle.Loader(
                os.path.join(td, "obj_linked.o"), main_opts={"base_addr": 0x0}
            )

            patcherex2_section = next(
                (s for s in ld.main_object.sections if s.name == ".patcherex2"), None
            )
            compiled_start = ld.all_objects[0].entry + base

            compiled = ld.memory.load(
                compiled_start,
                patcherex2_section.memsize - compiled_start,
            )
        return compiled

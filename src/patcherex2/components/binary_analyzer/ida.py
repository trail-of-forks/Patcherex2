from __future__ import annotations

import logging
import os
from collections.abc import Iterator
from typing import final, override

from patcherex2.components.binary_analyzer import BinaryAnalyzer
from patcherex2.components.binary_analyzer.symbol import (
    ExternalSymbol,
    MappedSymbol,
    Symbol,
)

logger = logging.getLogger(__name__)


@final
class IDAAnalyzer(BinaryAnalyzer):
    _DEFAULT_LOAD_BASE = 0x0

    def __init__(self, binary_path: str, **kwargs) -> None:
        from headless_ida import HeadlessIda

        self.binary_path = binary_path
        self.kwargs = kwargs
        self.ida_installation_path = (
            kwargs["ida_installation_path"]
            if "ida_installation_path" in kwargs
            else os.getenv("IDA_INSTALLATION_PATH")
        )
        self.processor = kwargs.get("processor", None)
        self._headlessida = HeadlessIda(
            self.ida_installation_path, self.binary_path, processor=self.processor
        )
        self._load_base = None
        ida_libs = [
            "idc",
            "idautils",
            "idaapi",
            "ida_funcs",
            "ida_xref",
            "ida_nalt",
            "ida_auto",
            "ida_hexrays",
            "ida_name",
            "ida_expr",
            "ida_typeinf",
            "ida_loader",
            "ida_lines",
            "ida_segment",
            "ida_gdl",
            "ida_ida",
            "ida_segregs",
            "ida_idp",
            "ida_bytes",
            "ida_kernwin",
            "ida_idaapi",
        ]
        for lib in ida_libs:
            setattr(self, lib, self._headlessida.import_module(lib))

    @property
    @override
    def load_base(self) -> int:
        if self._load_base is None:
            self._load_base = self.ida_nalt.get_imagebase()
        return self._load_base

    @override
    def normalize_addr(self, addr: int) -> int:
        if self.ida_ida.inf_is_dll():
            return addr - self.load_base
        return addr

    @override
    def denormalize_addr(self, addr: int) -> int:
        if self.ida_ida.inf_is_dll():
            return addr + self.load_base
        return addr

    @override
    def mem_addr_to_file_offset(self, addr: int) -> int:
        file_type = self.ida_loader.get_file_type_name()
        if "intel hex" in file_type.lower():
            return addr
        ida_addr = self.denormalize_addr(addr)
        file_offset = self.ida_loader.get_fileregion_offset(ida_addr)
        if file_offset == -1:
            raise ValueError(f"Memory address {hex(addr)} is not mapped to the file")
        return file_offset

    @override
    def get_basic_block(self, addr: int) -> dict[str, int | list[int]]:
        addr = self.denormalize_addr(addr)
        func = self.ida_funcs.get_func(addr)
        if func is None:
            raise ValueError(
                f"address {addr:#x} is not inside an IDA-recognized function"
            )
        instr_addrs = list(func.code_items())
        assert addr in instr_addrs, "Invalid address"
        flowchart = self.ida_gdl.FlowChart(f=func, flags=self.ida_gdl.FC_PREDS)

        for block in flowchart:
            if block.start_ea <= addr < block.end_ea:
                return {
                    "start": self.normalize_addr(block.start_ea),
                    "end": self.normalize_addr(block.end_ea),
                    "size": block.end_ea - block.start_ea,
                    "instruction_addrs": [
                        self.normalize_addr(ea)
                        for ea in instr_addrs
                        if block.start_ea <= ea < block.end_ea
                    ],
                }

    @override
    def get_instr_bytes_at(self, addr: int, num_instr: int = 1):
        addr = self.denormalize_addr(addr)
        total_bytes = b""
        current_addr = addr
        for _ in range(num_instr):
            instr_len = self.ida_bytes.get_item_size(current_addr)
            total_bytes += self.ida_bytes.get_bytes(current_addr, instr_len)
            current_addr += instr_len
        return total_bytes

    @override
    def get_unused_funcs(self) -> list[dict[str, int]]:
        logger.info("Getting unused functions with IDA")
        unused_funcs = []
        for index in range(self.ida_funcs.get_func_qty()):
            func = self.ida_funcs.getn_func(index)
            if func is None or func.end_ea <= func.start_ea:
                continue
            for _ in self.idautils.XrefsTo(func.start_ea, 0):
                break
            else:
                unused_funcs.append(
                    {
                        "addr": self.normalize_addr(func.start_ea),
                        "size": func.end_ea - func.start_ea,
                    }
                )
        return unused_funcs

    def _get_import_names(self) -> set[str]:
        import_names = set()

        def collect_import(_ea, name, _ordinal):
            if name:
                import_names.add(name)
            return 1

        for module in range(self.ida_nalt.get_import_module_qty()):
            self.ida_nalt.enum_import_names(module, collect_import)
        return import_names

    @override
    def iter_symbols(self) -> Iterator[Symbol]:
        logger.info("Getting all symbols with IDA")
        import_names = self._get_import_names()
        for symbol in range(self.ida_name.get_nlist_size()):
            name = self.ida_name.get_nlist_name(symbol)
            if not name:
                continue
            addr = self.ida_name.get_nlist_ea(symbol)
            if addr == self.ida_idaapi.BADADDR:
                continue
            segment = self.ida_segment.getseg(addr)
            if segment is None:
                continue
            if segment.type == self.ida_segment.SEG_XTRN:
                yield ExternalSymbol(name)
                continue
            func = self.ida_funcs.get_func(addr)
            normalized = self.normalize_addr(addr)
            if func is not None and func.start_ea == addr:
                if self.is_thumb(normalized):
                    normalized |= 1
                yield MappedSymbol(
                    name,
                    normalized,
                    is_stub=bool(func.flags & self.ida_funcs.FUNC_THUNK),
                )
                continue
            if name in import_names:
                yield ExternalSymbol(name)
                continue
            if segment.perm & self.ida_segment.SEGPERM_EXEC or not (
                segment.perm
                & (self.ida_segment.SEGPERM_READ | self.ida_segment.SEGPERM_WRITE)
            ):
                continue
            if not self.ida_bytes.has_user_name(self.ida_bytes.get_full_flags(addr)):
                continue
            yield MappedSymbol(name, normalized)

    @override
    def get_function(self, name_or_addr: int | str) -> dict[str, int] | None:
        if isinstance(name_or_addr, str):
            addr = self.ida_name.get_name_ea(self.ida_idaapi.BADADDR, name_or_addr)
            if addr == self.ida_idaapi.BADADDR:
                return None
        else:
            addr = self.denormalize_addr(name_or_addr)
        func = self.ida_funcs.get_func(addr)
        if func is None:
            return None
        return {
            "addr": self.normalize_addr(func.start_ea),
            "size": func.end_ea - func.start_ea,
        }

    @override
    def is_thumb(self, addr: int) -> bool:
        register = self.ida_idp.str2reg("T")
        if register < 0:
            return False
        return self.ida_segregs.get_sreg(self.denormalize_addr(addr), register) == 1

from __future__ import annotations

import logging
from abc import abstractmethod
from collections.abc import Generator, Iterable, Iterator
from contextlib import contextmanager
from typing import Protocol, Self, final, override

from patcherex2.components.binary_analyzer import (
    BasicBlock,
    BinaryAnalyzer,
    FunctionInfo,
)
from patcherex2.components.binary_analyzer.symbol import (
    ExternalSymbol,
    MappedSymbol,
    Symbol,
)

logger = logging.getLogger(__name__)


class IdaFunction(Protocol):
    """An IDA function's bounds, flags, and instruction addresses."""

    @property
    @abstractmethod
    def start_ea(self: Self) -> int: ...

    @property
    @abstractmethod
    def end_ea(self: Self) -> int: ...

    @property
    @abstractmethod
    def flags(self: Self) -> int: ...

    @abstractmethod
    def code_items(self: Self) -> Iterable[int]: ...


class IdaBlock(Protocol):
    """The address bounds of a basic block in IDA."""

    @property
    @abstractmethod
    def start_ea(self: Self) -> int: ...

    @property
    @abstractmethod
    def end_ea(self: Self) -> int: ...


class IdaSegment(Protocol):
    """The type and permissions of an IDA segment."""

    @property
    @abstractmethod
    def type(self: Self) -> int: ...

    @property
    @abstractmethod
    def perm(self: Self) -> int: ...


class IdaNameApi(Protocol):
    """Symbol enumeration and name lookup in IDA."""

    @abstractmethod
    def get_nlist_size(self: Self) -> int: ...

    @abstractmethod
    def get_nlist_name(self: Self, idx: int, /) -> str | None: ...

    @abstractmethod
    def get_nlist_ea(self: Self, idx: int, /) -> int: ...

    @abstractmethod
    def get_name_ea(self: Self, _from: int, name: str, /) -> int: ...


class IdaNaltApi(Protocol):
    """The base address of the image loaded in IDA."""

    @abstractmethod
    def get_imagebase(self: Self) -> int: ...


class IdaIdaApi(Protocol):
    """Access to the current IDA database's library classification."""

    @abstractmethod
    def inf_is_dll(self: Self) -> bool: ...


class IdaLoaderApi(Protocol):
    """File format and file offset lookup for an IDA image."""

    @abstractmethod
    def get_file_type_name(self: Self) -> str | None: ...

    @abstractmethod
    def get_fileregion_offset(self: Self, ea: int, /) -> int: ...


class IdaFuncsApi(Protocol):
    """Function lookup and enumeration in IDA."""

    @property
    @abstractmethod
    def FUNC_THUNK(self: Self) -> int: ...  # noqa: N802 - IDA publishes this name.

    @abstractmethod
    def get_func(self: Self, ea: int, /) -> IdaFunction | None: ...

    @abstractmethod
    def get_func_qty(self: Self) -> int: ...

    @abstractmethod
    def getn_func(self: Self, n: int, /) -> IdaFunction | None: ...


class IdaUtilsApi(Protocol):
    """Lookup of cross-references to an IDA address."""

    @abstractmethod
    def XrefsTo(  # noqa: N802 - IDA publishes this API name.
        self: Self, ea: int, flags: int, /
    ) -> Iterable[object]: ...


class IdaGdlApi(Protocol):
    """Control-flow graph construction for an IDA function."""

    @property
    @abstractmethod
    def FC_PREDS(self: Self) -> int: ...  # noqa: N802 - IDA publishes this name.

    @abstractmethod
    def FlowChart(  # noqa: N802 - IDA publishes this API name.
        self: Self, *, f: IdaFunction, flags: int
    ) -> Iterable[IdaBlock]: ...


class IdaBytesApi(Protocol):
    """Byte and item-size queries for an IDA address."""

    @abstractmethod
    def get_item_size(self: Self, ea: int, /) -> int: ...

    @abstractmethod
    def get_bytes(self: Self, ea: int, size: int, /) -> bytes: ...


class IdaIdpApi(Protocol):
    """Lookup of processor register numbers by name in IDA."""

    @abstractmethod
    def str2reg(self: Self, p: str, /) -> int: ...


class IdaSegregsApi(Protocol):
    """Segment register values at an IDA address."""

    @abstractmethod
    def get_sreg(self: Self, ea: int, rg: int, /) -> int: ...


class IdaSegmentApi(Protocol):
    """Lookup and classification of IDA segments."""

    @property
    @abstractmethod
    def SEG_XTRN(self: Self) -> int: ...  # noqa: N802 - IDA publishes this name.

    @abstractmethod
    def getseg(self: Self, ea: int, /) -> IdaSegment | None: ...


class IdaIdaapiApi(Protocol):
    """IDA's sentinel for an invalid address."""

    @property
    @abstractmethod
    def BADADDR(self: Self) -> int: ...  # noqa: N802 - IDA publishes this name.


@final
class IDAAnalyzer(BinaryAnalyzer):
    """Analyze a binary's instructions, symbols, and control flow with IDA."""

    @classmethod
    @contextmanager
    def load_binary(
        cls: type[Self],
        binary_path: str,
        processor: str | None = None,
    ) -> Generator[Self]:
        """Open a binary with IDAlib and close its database after analysis."""
        # IDAlib requires idapro to be imported before any IDAPython module.
        import idapro  # ty: ignore[import-not-found]  # Optional IDA runtime.

        arguments = None if processor is None else f"-p{processor}"
        status = idapro.open_database(binary_path, True, arguments)
        if status != 0:
            raise RuntimeError(f"IDA failed to open and analyze {binary_path!r} (status {status})")

        try:
            import ida_bytes  # ty: ignore[import-not-found]  # Provided by IDAlib.
            import ida_funcs  # ty: ignore[import-not-found]  # Provided by IDAlib.
            import ida_gdl  # ty: ignore[import-not-found]  # Provided by IDAlib.
            import ida_ida  # ty: ignore[import-not-found]  # Provided by IDAlib.
            import ida_idaapi  # ty: ignore[import-not-found]  # Provided by IDAlib.
            import ida_idp  # ty: ignore[import-not-found]  # Provided by IDAlib.
            import ida_loader  # ty: ignore[import-not-found]  # Provided by IDAlib.
            import ida_nalt  # ty: ignore[import-not-found]  # Provided by IDAlib.
            import ida_name  # ty: ignore[import-not-found]  # Provided by IDAlib.
            import ida_segment  # ty: ignore[import-not-found]  # Provided by IDAlib.
            import ida_segregs  # ty: ignore[import-not-found]  # Provided by IDAlib.
            import idautils  # ty: ignore[import-not-found]  # Provided by IDAlib.

            yield cls(
                ida_name=ida_name,
                ida_nalt=ida_nalt,
                ida_ida=ida_ida,
                ida_loader=ida_loader,
                ida_funcs=ida_funcs,
                idautils=idautils,
                ida_gdl=ida_gdl,
                ida_bytes=ida_bytes,
                ida_idp=ida_idp,
                ida_segregs=ida_segregs,
                ida_segment=ida_segment,
                ida_idaapi=ida_idaapi,
            )
        finally:
            idapro.close_database()

    def __init__(
        self,
        *,
        ida_name: IdaNameApi,
        ida_nalt: IdaNaltApi,
        ida_ida: IdaIdaApi,
        ida_loader: IdaLoaderApi,
        ida_funcs: IdaFuncsApi,
        idautils: IdaUtilsApi,
        ida_gdl: IdaGdlApi,
        ida_bytes: IdaBytesApi,
        ida_idp: IdaIdpApi,
        ida_segregs: IdaSegregsApi,
        ida_segment: IdaSegmentApi,
        ida_idaapi: IdaIdaapiApi,
    ) -> None:
        self.ida_name: IdaNameApi = ida_name
        self.ida_nalt: IdaNaltApi = ida_nalt
        self.ida_ida: IdaIdaApi = ida_ida
        self.ida_loader: IdaLoaderApi = ida_loader
        self.ida_funcs: IdaFuncsApi = ida_funcs
        self.idautils: IdaUtilsApi = idautils
        self.ida_gdl: IdaGdlApi = ida_gdl
        self.ida_bytes: IdaBytesApi = ida_bytes
        self.ida_idp: IdaIdpApi = ida_idp
        self.ida_segregs: IdaSegregsApi = ida_segregs
        self.ida_segment: IdaSegmentApi = ida_segment
        self.ida_idaapi: IdaIdaapiApi = ida_idaapi
        self._load_base: int | None = None

    @property
    @override
    def load_base(self: Self) -> int:
        if self._load_base is None:
            self._load_base = self.ida_nalt.get_imagebase()
        return self._load_base

    @override
    def normalize_addr(self: Self, addr: int) -> int:
        if self.ida_ida.inf_is_dll():
            return addr - self.load_base
        return addr

    @override
    def denormalize_addr(self: Self, addr: int) -> int:
        if self.ida_ida.inf_is_dll():
            return addr + self.load_base
        return addr

    @override
    def mem_addr_to_file_offset(self: Self, addr: int) -> int:
        file_type = self.ida_loader.get_file_type_name()
        if file_type is not None and "intel hex" in file_type.lower():
            return addr
        ida_addr = self.denormalize_addr(addr)
        file_offset = self.ida_loader.get_fileregion_offset(ida_addr)
        if file_offset == -1:
            raise ValueError(f"Memory address {hex(addr)} is not mapped to the file")
        return file_offset

    @override
    def get_basic_block(self: Self, addr: int) -> BasicBlock:
        addr = self.denormalize_addr(addr)
        func = self.ida_funcs.get_func(addr)
        if func is None:
            raise ValueError(f"address {addr:#x} is not inside an IDA-recognized function")
        instr_addrs = list(func.code_items())
        assert addr in instr_addrs, "Invalid address"
        flowchart = self.ida_gdl.FlowChart(f=func, flags=self.ida_gdl.FC_PREDS)

        for block in flowchart:
            if block.start_ea <= addr < block.end_ea:
                return BasicBlock(
                    start=self.normalize_addr(block.start_ea),
                    size=block.end_ea - block.start_ea,
                    instruction_addrs=tuple(
                        self.normalize_addr(ea)
                        for ea in instr_addrs
                        if block.start_ea <= ea < block.end_ea
                    ),
                )
        raise ValueError(f"Cannot find a block containing address {addr:#x}")

    @override
    def get_instr_bytes_at(self: Self, addr: int, num_instr: int = 1) -> bytes:
        addr = self.denormalize_addr(addr)
        total_bytes = b""
        current_addr = addr
        for _ in range(num_instr):
            instr_len = self.ida_bytes.get_item_size(current_addr)
            total_bytes += self.ida_bytes.get_bytes(current_addr, instr_len)
            current_addr += instr_len
        return total_bytes

    @override
    def get_unused_funcs(self: Self) -> list[FunctionInfo]:
        logger.info("Getting unused functions with IDA")
        unused_funcs: list[FunctionInfo] = []
        for index in range(self.ida_funcs.get_func_qty()):
            func = self.ida_funcs.getn_func(index)
            if func is None or func.end_ea <= func.start_ea:
                continue
            for _ in self.idautils.XrefsTo(func.start_ea, 0):
                break
            else:
                unused_funcs.append(
                    FunctionInfo(
                        addr=self.normalize_addr(func.start_ea),
                        size=func.end_ea - func.start_ea,
                    )
                )
        return unused_funcs

    @override
    def iter_symbols(self: Self) -> Iterator[Symbol]:
        logger.info("Getting all symbols with IDA")
        for symbol in range(self.ida_name.get_nlist_size()):
            name = self.ida_name.get_nlist_name(symbol)
            if not name:
                continue
            addr = self.ida_name.get_nlist_ea(symbol)
            if addr == self.ida_idaapi.BADADDR:
                continue

            # Imports live in a segment the analyzer synthesises to anchor names
            # whose definitions come from elsewhere; those addresses are
            # placeholders rather than locations.
            segment = self.ida_segment.getseg(addr)
            if segment is not None and segment.type == self.ida_segment.SEG_XTRN:
                yield ExternalSymbol(name=name)
                continue

            address: int = self.normalize_addr(addr)
            func = self.ida_funcs.get_func(addr)
            if func is not None and func.start_ea == addr:
                # Only an entry point takes the instruction-set bit; setting it
                # on data would hand out an address one byte past the datum.
                if self.is_thumb(address):
                    address += 1
                is_stub = bool(func.flags & self.ida_funcs.FUNC_THUNK)
                yield MappedSymbol(name=name, addr=address, is_stub=is_stub)
            else:
                yield MappedSymbol(name=name, addr=address)

    @override
    def get_all_symbols(self: Self) -> dict[str, MappedSymbol]:
        return super().get_all_symbols()

    @override
    def get_function(self: Self, name_or_addr: int | str) -> FunctionInfo | None:
        if isinstance(name_or_addr, str):
            addr = self.ida_name.get_name_ea(self.ida_idaapi.BADADDR, name_or_addr)
            if addr == self.ida_idaapi.BADADDR:
                return None
        else:
            addr = self.denormalize_addr(name_or_addr)
        func = self.ida_funcs.get_func(addr)
        if func is None:
            return None
        return FunctionInfo(
            addr=self.normalize_addr(func.start_ea),
            size=func.end_ea - func.start_ea,
        )

    @override
    def is_thumb(self: Self, addr: int) -> bool:
        addr = self.denormalize_addr(addr)
        return self.ida_segregs.get_sreg(addr, self.ida_idp.str2reg("T")) == 1

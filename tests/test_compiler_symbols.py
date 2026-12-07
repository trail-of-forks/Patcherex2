import os
import subprocess
from collections.abc import Sequence
from types import SimpleNamespace

import pytest

from patcherex2.components.binary_analyzer import BinaryAnalyzer
from patcherex2.components.binary_analyzer.angr import AngrAnalyzer
from patcherex2.components.binary_analyzer.ida import IDAAnalyzer
from patcherex2.components.binary_analyzer.symbol import ExternalSymbol, MappedSymbol
from patcherex2.components.command_runner import DEFAULT_COMMAND_RUNNER
from patcherex2.components.compilers.clang import Clang
from patcherex2.components.compilers.compiler import UndefinedSymbolError
from patcherex2.targets import ElfAmd64Linux

BIN_LOCATION = os.path.join(
    os.path.dirname(os.path.realpath(__file__)), "test_binaries"
)
BINARY = os.path.join(BIN_LOCATION, "amd64", "printf_nopie")
EXTERN_DATA_CODE = (
    "extern char g_auth_token[128]; char *f(void) { return g_auth_token; }"
)


def make_compiler(
    symbols=None, binary_analyzer=None, *, command_runner=DEFAULT_COMMAND_RUNNER
):
    patcherex = SimpleNamespace(
        symbols={} if symbols is None else symbols,
        binary_analyzer=(
            SimpleNamespace(get_all_symbols=dict)
            if binary_analyzer is None
            else binary_analyzer
        ),
        binfmt_tool=SimpleNamespace(is_position_independent=False),
    )
    patcherex.target = ElfAmd64Linux(patcherex, BINARY)
    patcherex.archinfo = patcherex.target.get_archinfo(None)
    return Clang(
        patcherex,
        compiler_flags=["-target", "x86_64-linux-gnu"],
        command_runner=command_runner,
    )


def test_angr_exports_object_symbols():
    analyzer = AngrAnalyzer(BINARY)

    assert "_IO_stdin_used" in analyzer.get_all_symbols()


def test_angr_excludes_imported_and_common_objects():
    imported = SimpleNamespace(
        name="imported",
        is_import=True,
        is_common=False,
        is_function=False,
        type=SimpleNamespace(name="TYPE_OBJECT"),
        rebased_addr=0,
    )
    common = SimpleNamespace(
        name="common",
        is_import=False,
        is_common=True,
        is_function=False,
        type=SimpleNamespace(name="TYPE_OBJECT"),
        rebased_addr=0,
    )
    defined = SimpleNamespace(
        name="defined",
        is_import=False,
        is_common=False,
        is_function=False,
        type=SimpleNamespace(name="TYPE_OBJECT"),
        rebased_addr=0x401000,
    )

    analyzer = AngrAnalyzer(BINARY)
    analyzer._cfg = object()
    analyzer._p = SimpleNamespace(
        loader=SimpleNamespace(
            main_object=SimpleNamespace(pic=False, symbols=[imported, common, defined])
        ),
        kb=SimpleNamespace(functions={}),
    )

    assert list(analyzer.iter_symbols()) == [
        ExternalSymbol("imported"),
        MappedSymbol("defined", 0x401000),
    ]
    assert analyzer.get_all_symbols() == {"defined": MappedSymbol("defined", 0x401000)}


def test_angr_keeps_aligned_functions_without_an_alignment_marker():
    analyzer = AngrAnalyzer(BINARY)
    analyzer._cfg = object()
    function = SimpleNamespace(
        name="aligned", addr=0x2000, alignment=16, is_simprocedure=False, is_plt=False
    )
    analyzer._p = SimpleNamespace(
        loader=SimpleNamespace(main_object=SimpleNamespace(pic=False, symbols=[])),
        kb=SimpleNamespace(functions={function.addr: function}),
    )

    assert analyzer.get_all_symbols() == {"aligned": MappedSymbol("aligned", 0x2000)}


def test_ida_excludes_imported_data_but_keeps_functions_and_named_data():
    entries = [
        ("imported", 0x1000),
        ("imported", 0x2000),
        ("defined", 0x3000),
        ("code_label", 0x4000),
    ]
    analyzer = IDAAnalyzer.__new__(IDAAnalyzer)
    analyzer.ida_name = SimpleNamespace(
        get_nlist_size=lambda: len(entries),
        get_nlist_name=lambda index: entries[index][0],
        get_nlist_ea=lambda index: entries[index][1],
    )
    analyzer.ida_nalt = SimpleNamespace(
        get_import_module_qty=lambda: 1,
        enum_import_names=lambda _module, callback: callback(0x1000, "imported", 1),
    )
    analyzer.ida_idaapi = SimpleNamespace(BADADDR=-1)
    analyzer.ida_funcs = SimpleNamespace(
        get_func=lambda addr: (
            SimpleNamespace(start_ea=addr, flags=0) if addr == 0x2000 else None
        ),
        FUNC_THUNK=0x80,
    )
    analyzer.ida_segment = SimpleNamespace(
        getseg=lambda _addr: SimpleNamespace(type=0, perm=4),
        SEG_XTRN=1,
        SEGPERM_EXEC=1,
        SEGPERM_READ=4,
        SEGPERM_WRITE=2,
    )
    analyzer.ida_bytes = SimpleNamespace(
        get_full_flags=lambda addr: addr,
        has_user_name=lambda flags: flags in (0x1000, 0x3000),
    )
    analyzer.is_thumb = lambda addr: False
    analyzer.normalize_addr = lambda addr: addr

    assert analyzer.get_all_symbols() == {
        "imported": MappedSymbol("imported", 0x2000),
        "defined": MappedSymbol("defined", 0x3000),
    }


def test_compile_accepts_analyzer_object_symbol():
    analyzer = AngrAnalyzer(BINARY)
    compiler = make_compiler(binary_analyzer=analyzer)

    assert compiler.compile(
        "extern int _IO_stdin_used; int f(void) { return _IO_stdin_used; }"
    )


def test_compile_rejects_unresolved_extern_data():
    with pytest.raises(UndefinedSymbolError, match="g_auth_token"):
        make_compiler().compile(EXTERN_DATA_CODE)


def test_compile_accepts_defined_extern_data():
    compiled = make_compiler({"g_auth_token": 0x404100}).compile(EXTERN_DATA_CODE)

    assert compiled


def test_compile_caches_object_but_relinks_for_each_base():
    symbol_calls = 0

    def get_all_symbols():
        nonlocal symbol_calls
        symbol_calls += 1
        return {}

    compile_calls = 0
    link_calls = 0

    class RecordingRunner:
        def run(self, args: Sequence[str], /) -> subprocess.CompletedProcess[bytes]:
            nonlocal compile_calls, link_calls
            if "-c" in args:
                compile_calls += 1
            elif args[0] == compiler._linker:
                link_calls += 1
            return DEFAULT_COMMAND_RUNNER.run(args)

    compiler = make_compiler(
        {"external": 0x400000},
        binary_analyzer=SimpleNamespace(get_all_symbols=get_all_symbols),
        command_runner=RecordingRunner(),
    )
    code = "extern int external(void); int f(void) { return external(); }"

    first = compiler.compile(code, base=0x1000)
    second = compiler.compile(code, base=0x2000)

    assert first != second
    assert compile_calls == 1
    assert link_calls == 2
    assert symbol_calls == 1


@pytest.mark.parametrize("reverse", [False, True])
def test_symbol_resolution_uses_unique_definitions(reverse):
    symbols = [
        MappedSymbol("same", 4),
        MappedSymbol("same", 4),
        MappedSymbol("resolved", 8, is_stub=True),
        MappedSymbol("resolved", 12),
        MappedSymbol("ambiguous", 16),
        MappedSymbol("ambiguous", 20),
        ExternalSymbol("imported"),
    ]
    if reverse:
        symbols.reverse()
    analyzer = SimpleNamespace(iter_symbols=lambda: iter(symbols))
    assert BinaryAnalyzer.get_all_symbols(analyzer) == {
        "same": MappedSymbol("same", 4),
        "resolved": MappedSymbol("resolved", 12),
    }

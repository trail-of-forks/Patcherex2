from types import SimpleNamespace

import keystone
import pytest

from patcherex2.components.assemblers.assembler import UnresolvedSymbolError
from patcherex2.components.assemblers.keystone import Keystone
from patcherex2.components.binary_analyzers.symbol import MappedSymbol


@pytest.fixture
def assembler():
    mapped = {"puts": MappedSymbol("puts", 0x2000)}
    analyzer = SimpleNamespace(get_all_symbols=lambda: mapped)
    return Keystone(
        SimpleNamespace(binary_analyzer=analyzer, symbols={"data": 0x1000}),
        keystone.KS_ARCH_X86,
        keystone.KS_MODE_64,
    )


def test_resolves_all_symbol_sources_and_repeated_references(assembler):
    code = "<puts> <data> <local.1> <puts>"
    assert (
        assembler.resolve_symbols(code, {"local.1": 0x30})
        == "0x2000 0x1000 0x30 0x2000"
    )


def test_explicit_addresses_override_analyzer_and_patch_symbols(assembler):
    assembler.p.symbols["puts"] = 0x5000
    assert assembler.resolve_symbols("<puts>") == "0x2000"
    assert assembler.resolve_symbols("<puts>", {"puts": 0x42}) == "0x42"


def test_braces_remain_literal_even_when_a_symbol_matches_a_register(assembler):
    code = "push {r7}\npush {r0-r3, lr}\nb <r7>"
    assert (
        assembler.resolve_symbols(code, {"r7": 0x40})
        == "push {r7}\npush {r0-r3, lr}\nb 0x40"
    )


def test_reports_all_unresolved_names(assembler):
    with pytest.raises(UnresolvedSymbolError, match=r"<first>.*<second>"):
        assembler.resolve_symbols("<second> <first> <second>")


def test_assembly_bit_shifts_are_preserved(assembler):
    assert assembler.resolve_symbols(".word 1<<4>>2") == ".word 1<<4>>2"

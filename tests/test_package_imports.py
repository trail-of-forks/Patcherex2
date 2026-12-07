import sys

import pytest


def test_asset_resolver_finds_cached_toolchain(tmp_path, monkeypatch):
    from patcherex2.components.assets import DEFAULT_ASSET_RESOLVER
    from patcherex2.components.assets.assets import Assets

    tool = tmp_path / "llvm_recomp"
    tool.mkdir()
    monkeypatch.setattr(Assets, "ASSETS_DIR", tmp_path)
    monkeypatch.setitem(Assets.ASSETS["llvm_recomp"], "path", tool)
    assert DEFAULT_ASSET_RESOLVER.resolve("llvm_recomp") == tool


def test_riscv_backends_report_missing_extra(monkeypatch):
    monkeypatch.setitem(sys.modules, "nyxstone", None)
    from patcherex2.targets.ihex_riscv32_bare import IHexRiscv32Bare

    target = IHexRiscv32Bare(None, "sample.hex")
    for factory in (target.get_assembler, target.get_disassembler):
        with pytest.raises(
            ModuleNotFoundError, match=r"patcherex2\[nyxstone\]"
        ) as caught:
            factory(None)
        assert caught.value.name == "nyxstone"


def test_riscv_nyxstone_round_trip():
    pytest.importorskip("nyxstone")
    from patcherex2.targets.ihex_riscv32_bare import IHexRiscv32Bare

    target = IHexRiscv32Bare(None, "sample.hex")
    encoded = target.get_assembler(None).assemble("addi a0, a0, 1")
    (instruction,) = target.get_disassembler(None).disassemble(encoded)
    assert instruction.size == len(encoded)
    assert str(instruction) == "addi a0, a0, 1"

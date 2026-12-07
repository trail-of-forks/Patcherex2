from pathlib import Path
from unittest.mock import Mock

import pytest

from patcherex2.components.binary_analyzers.angr import AngrAnalyzer


@pytest.mark.parametrize("supplied", [{}, {"normalize": False}])
@pytest.mark.parametrize("use_callback", [False, True])
def test_cfg_options_and_graph_are_cached(monkeypatch, supplied, use_callback):
    project = Mock()
    monkeypatch.setattr("angr.Project", Mock(return_value=project))
    original = dict(supplied)
    resolve = Mock(return_value=supplied)
    analyzer = AngrAnalyzer(
        "sample", angr_cfg_kwargs=resolve if use_callback else supplied
    )

    resolve.assert_not_called()
    cfg = analyzer.cfg
    assert analyzer.cfg is cfg
    if use_callback:
        resolve.assert_called_once_with(project)
    project.analyses.CFGFast.assert_called_once_with(**{"normalize": True, **original})
    assert supplied == original


def test_cfg_resolver_error_can_be_retried(monkeypatch):
    project = Mock()
    monkeypatch.setattr("angr.Project", Mock(return_value=project))
    resolve = Mock(side_effect=[ValueError("missing region"), {}])
    analyzer = AngrAnalyzer("sample", angr_cfg_kwargs=resolve)

    with pytest.raises(ValueError, match="missing region"):
        _ = analyzer.cfg
    project.analyses.CFGFast.assert_not_called()
    assert analyzer.cfg is project.analyses.CFGFast.return_value
    assert resolve.call_count == 2


def test_pie_cfg_uses_loaded_symbol_addresses():
    def scope(project):
        main = project.loader.main_object.get_symbol("main")
        start = main.rebased_addr
        return {"regions": [(start, start + main.size)], "function_starts": [start]}

    binary = Path(__file__).parent / "test_binaries/amd64/printf_pie"
    analyzer = AngrAnalyzer(str(binary), angr_cfg_kwargs=scope)
    main = analyzer.p.loader.main_object.get_symbol("main")
    assert main is not None
    assert analyzer.cfg.model.get_any_node(main.rebased_addr) is not None
    assert analyzer.cfg.model.get_any_node(analyzer.p.entry) is None

"""Exercise the optional local pipe without requiring Ubuntu on CI hosts."""

import io
import json
import queue
from types import SimpleNamespace

import pytest
from veto.detectors import presidio, wsl_nlp


def proxy(monkeypatch, row):
    proc = SimpleNamespace(stdin=io.StringIO(), poll=lambda: None, wait=lambda **kw: 0)
    responses = queue.Queue()
    responses.put(row)
    monkeypatch.setattr(wsl_nlp, "_process", proc)
    monkeypatch.setattr(wsl_nlp, "_responses", responses)
    return proc


def test_local_protocol(monkeypatch):
    proc = proxy(monkeypatch, '[["PAN",0,10]]')
    text = 'ABCDE1234F\nquote " and Unicode \u0c95'
    assert wsl_nlp.scan(text) == [("PAN", 0, 10)]
    assert json.loads(proc.stdin.getvalue()) == text
    assert len(proc.stdin.getvalue().splitlines()) == 1


@pytest.mark.parametrize(
    "row", [None, "null", "bad", '[["PAN",0,200]]', '[["OTHER",0,1]]']
)
def test_fail_closed(monkeypatch, row):
    proxy(monkeypatch, row)
    with pytest.raises(RuntimeError, match="unavailable"):
        wsl_nlp.scan("abc")
    assert wsl_nlp._process is None


def test_worker_output(monkeypatch):
    monkeypatch.setattr(presidio, "native_spans", lambda text: [("PAN", 0, 10)])
    monkeypatch.setattr(wsl_nlp.sys, "stdin", io.StringIO('"ABCDE1234F"\ninvalid\n'))
    output = io.StringIO()
    monkeypatch.setattr(wsl_nlp.sys, "stdout", output)
    wsl_nlp.serve()
    assert output.getvalue().splitlines() == ['[["PAN", 0, 10]]', "null"]

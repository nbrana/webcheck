from __future__ import annotations

from pathlib import Path

from webcheck.iis import iis_signals
from webcheck.inputs import parse_hostnames
from webcheck.models import Capture


def _cap(**kw) -> Capture:
    return Capture(url="https://example.com/", via="hostname", ok=True, **kw)


def test_server_header() -> None:
    assert iis_signals(_cap(server="Microsoft-IIS/10.0")) == ["Server: Microsoft-IIS/10.0"]


def test_aspnet_headers() -> None:
    r = iis_signals(_cap(powered_by="ASP.NET", aspnet_version="4.0.30319"))
    assert len(r) == 2


def test_default_page_title() -> None:
    assert iis_signals(_cap(title="IIS Windows Server"))


def test_error_page_body() -> None:
    assert iis_signals(_cap(text_excerpt="HTTP Error 404.0 - Not Found\nThe resource..."))
    assert iis_signals(_cap(text_excerpt="Server Error in '/' Application."))


def test_non_iis() -> None:
    assert iis_signals(_cap(server="nginx", powered_by="PHP/8.3", title="Welcome")) == []


def test_parse_hostnames(tmp_path: Path) -> None:
    f = tmp_path / "h.txt"
    f.write_text("hostname\nA.example.com\na.example.com\n# c\n\nhttps://b.example.com/x\nc.example.com,1.2.3.4\n")
    assert parse_hostnames(f) == ["a.example.com", "b.example.com", "c.example.com"]

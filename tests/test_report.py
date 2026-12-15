from __future__ import annotations

from pathlib import Path

from webcheck.models import Capture, Pair
from webcheck.report import build_report
from webcheck.shots import build_shots_report

_PHASH = "0123456789abcdef"


def test_report_surfaces_exposed_pairs(tmp_path: Path) -> None:
    pair = Pair(
        hostname="example.com",
        ip="93.184.216.34",
        by_hostname=Capture(
            url="https://example.com/",
            via="hostname",
            ok=True,
            title="Welcome to nginx",
            screenshot="host.png",
            phash=_PHASH,
        ),
        by_ip=Capture(
            url="https://93.184.216.34/",
            via="ip",
            ok=True,
            title="Welcome to nginx",
            screenshot="ip.png",
            phash=_PHASH,
        ),
        verdict="exposed",
        reasons=["hostname looks like a default page"],
        score=400,
    )
    path = build_report([pair], tmp_path)
    html = path.read_text()
    assert "--exposed:" in html
    assert 'data-filter="exposed"' in html
    assert 'class="tag exposed"' in html
    assert "exposed" in html
    assert '<details class="pair" data-verdict="exposed" data-host="example.com 93.184.216.34" open>' in html


def test_report_search_box_filters_by_host(tmp_path: Path) -> None:
    pair = Pair(
        hostname="example.com",
        ip="93.184.216.34",
        by_hostname=Capture(url="https://example.com/", via="hostname", ok=True),
        by_ip=Capture(url="https://93.184.216.34/", via="ip", ok=True),
        verdict="same",
    )
    path = build_report([pair], tmp_path)
    html = path.read_text()
    # The search box and per-pair haystack must exist for the JS to work.
    assert 'type="search"' in html
    assert 'data-host="example.com 93.184.216.34"' in html
    assert "el.dataset.host.includes(q)" in html


def test_shots_report_has_host_search_box(tmp_path: Path) -> None:
    cap = Capture(url="https://example.com/", via="hostname", ok=True, status=200)
    path = build_shots_report([("example.com", cap)], tmp_path)
    html = path.read_text()
    assert 'id="search"' in html
    assert 'data-host="example.com"' in html
    assert "c.dataset.host.includes(q)" in html

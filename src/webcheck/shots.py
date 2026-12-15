"""Hostname-only screenshot run (`webcheck shots`).

No IPs and no pairing: each host is rendered once by name, https first and
http as a fallback when https never connects. Uses the same two-pass TLS
visit as the paired capture. Output goes to its own directory as
`shots.json`, `iis.csv`, and `shots.html`, with PNGs under `shots/`.
"""

from __future__ import annotations

import asyncio
import csv
import html
import json
from dataclasses import asdict
from pathlib import Path

from playwright.async_api import async_playwright

from .capture import visit_url
from .iis import iis_signals
from .models import Capture


def _slug(host: str) -> str:
    return "".join(c if c.isalnum() or c in "-._" else "_" for c in host)


async def _shoot(browser, host: str, out_dir: Path, timeout_ms: int) -> Capture:
    shot = out_dir / "shots" / f"{_slug(host)}.png"
    cap = await visit_url(browser, f"https://{host}/", "hostname", shot, timeout_ms)
    if cap.ok or cap.tls_error:
        return cap
    plain = await visit_url(browser, f"http://{host}/", "hostname", shot, timeout_ms)
    if plain.ok:
        return plain
    cap.error = f"https: {cap.error} | http: {plain.error}"
    return cap


async def shoot_all(
    hosts: list[str], out_dir: Path, concurrency: int = 4, timeout_ms: int = 20000, on_done=None
) -> list[tuple[str, Capture]]:
    out_dir.mkdir(parents=True, exist_ok=True)
    semaphore = asyncio.Semaphore(concurrency)
    results: list[tuple[str, Capture] | None] = [None] * len(hosts)
    async with async_playwright() as pw:
        browser = await pw.chromium.launch()
        try:
            async def worker(i: int, host: str) -> None:
                async with semaphore:
                    cap = await _shoot(browser, host, out_dir, timeout_ms)
                    results[i] = (host, cap)
                    if on_done:
                        on_done(host, cap)

            await asyncio.gather(*(worker(i, h) for i, h in enumerate(hosts)))
        finally:
            await browser.close()
    return [r for r in results if r is not None]


def write_shots(results: list[tuple[str, Capture]], out_dir: Path) -> None:
    rows = [{"hostname": h, "capture": asdict(c), "iis": iis_signals(c)} for h, c in results]
    (out_dir / "shots.json").write_text(json.dumps({"hosts": rows}, indent=2))

    with (out_dir / "iis.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["hostname", "url", "status", "server", "x_powered_by", "x_aspnet_version", "title", "evidence"])
        for h, c in results:
            reasons = iis_signals(c)
            if reasons:
                w.writerow([h, c.final_url or c.url, c.status, c.server, c.powered_by,
                            c.aspnet_version, c.title, "; ".join(reasons)])


def read_shots(out_dir: Path) -> list[tuple[str, Capture]]:
    payload = json.loads((out_dir / "shots.json").read_text())
    return [(r["hostname"], Capture(**r["capture"])) for r in payload["hosts"]]


_CSS = """
body{margin:0;font:14px/1.5 system-ui,sans-serif;background:#f6f7f9;color:#14171a}
header{padding:20px 28px;border-bottom:1px solid #dfe3e8}
.f{padding:10px 28px;position:sticky;top:0;background:#f6f7f9;border-bottom:1px solid #dfe3e8}
.f input[type="search"]{font:inherit;padding:4px 12px;border:1px solid #dfe3e8;border-radius:999px;margin-left:8px;min-width:200px}
main{display:grid;grid-template-columns:repeat(auto-fill,minmax(340px,1fr));gap:16px;padding:20px 28px}
.c{background:#fff;border:1px solid #dfe3e8;border-radius:8px;overflow:hidden}
.c img{width:100%;display:block;border-bottom:1px solid #dfe3e8}
.c div{padding:8px 12px}.h{font-weight:600;word-break:break-all}.m{color:#5b6672;font-size:12px;word-break:break-all}
.iis{border-color:#b42318;box-shadow:0 0 0 2px #b42318}.tag{color:#b42318;font-weight:600;font-size:12px}
.hide{display:none}
"""


def build_shots_report(results: list[tuple[str, Capture]], out_dir: Path) -> Path:
    ordered = sorted(results, key=lambda r: (not iis_signals(r[1]), not r[1].ok, r[0]))
    n_iis = sum(1 for _, c in results if iis_signals(c))
    n_ok = sum(1 for _, c in results if c.ok)
    cards = []
    for host, c in ordered:
        reasons = iis_signals(c)
        e = html.escape
        img = f'<a href="shots/{e(c.screenshot)}"><img loading="lazy" src="shots/{e(c.screenshot)}"></a>' if c.screenshot else ""
        meta = " · ".join(x for x in (str(c.status or ""), c.server or "", c.title or "") if x)
        cards.append(
            f'<section class="c{" iis" if reasons else ""}" data-iis="{int(bool(reasons))}" data-ok="{int(c.ok)}" data-host="{e(host)}">{img}<div>'
            f'<div class="h">{e(host)}</div>'
            + (f'<div class="tag">IIS: {e("; ".join(reasons))}</div>' if reasons else "")
            + f'<div class="m">{e(c.final_url or c.url)}</div><div class="m">{e(meta)}</div>'
            + (f'<div class="m">{"cert error · " if c.tls_error else ""}{e(c.error or "")}</div>' if c.error or c.tls_error else "")
            + "</div></section>"
        )
    page = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>webcheck shots</title><style>{_CSS}</style></head>
<body><header><h1>webcheck shots</h1><div class="m">{len(results)} hosts · {n_ok} rendered · {n_iis} IIS</div></header>
<div class="f"><label><input type="checkbox" id="only"> IIS only</label>
<label><input type="checkbox" id="live"> rendered only</label>
<input type="search" id="search" placeholder="find a host" autocomplete="off"></div>
<main>{''.join(cards)}</main>
<script>
const f=()=>{{const i=only.checked,l=live.checked,q=(document.getElementById('search').value||'').trim().toLowerCase();document.querySelectorAll('.c').forEach(c=>c.classList.toggle('hide',(i&&c.dataset.iis!=='1')||(l&&c.dataset.ok!=='1')||(q&&!c.dataset.host.includes(q))))}};
only.onchange=live.onchange=f;
document.getElementById('search').oninput=f;
</script></body></html>"""
    path = out_dir / "shots.html"
    path.write_text(page)
    return path

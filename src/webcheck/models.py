"""Core data shapes shared by capture, compare, and report."""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass, asdict, field
from pathlib import Path


@dataclass(frozen=True)
class Target:
    """One host to audit, and the IP we were told to reach it at."""

    hostname: str
    ip: str

    @property
    def slug(self) -> str:
        """Filesystem-safe stem, unique per (hostname, ip) pair."""
        safe_host = "".join(c if c.isalnum() or c in "-._" else "_" for c in self.hostname)
        safe_ip = self.ip.replace(":", "-").replace(".", "-")
        return f"{safe_host}__{safe_ip}"


@dataclass
class Capture:
    """Result of rendering one URL. `error` set means the page never loaded."""

    url: str
    via: str  # "hostname" or "ip"
    ok: bool = False
    status: int | None = None
    final_url: str | None = None
    title: str | None = None
    server: str | None = None
    powered_by: str | None = None  # X-Powered-By
    aspnet_version: str | None = None  # X-AspNet-Version
    redirects: list[str] = field(default_factory=list)
    screenshot: str | None = None  # path relative to the output dir
    phash: str | None = None
    error: str | None = None
    tls_error: bool = False
    has_password: bool = False
    generator: str | None = None
    headings: list[str] = field(default_factory=list)
    text_excerpt: str | None = None


@dataclass
class Pair:
    """Both captures for one target, plus the verdict comparing them."""

    hostname: str
    ip: str
    by_hostname: Capture
    by_ip: Capture
    verdict: str = "unknown"  # differs | exposed | same | cert-err | unreachable | unknown
    reasons: list[str] = field(default_factory=list)
    score: int = 0  # higher sorts earlier in the report

    def to_dict(self) -> dict:
        return {
            "hostname": self.hostname,
            "ip": self.ip,
            "by_hostname": asdict(self.by_hostname),
            "by_ip": asdict(self.by_ip),
            "verdict": self.verdict,
            "reasons": self.reasons,
            "score": self.score,
        }


def write_results(pairs: list[Pair], out_dir: Path) -> Path:
    path = out_dir / "results.json"
    payload = {"pairs": [p.to_dict() for p in pairs]}
    path.write_text(json.dumps(payload, indent=2))
    return path


def write_results_csv(pairs: list[Pair], out_dir: Path) -> Path:
    """Flat, spreadsheet-friendly view of the same verdicts."""
    path = out_dir / "results.csv"
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow([
            "hostname", "ip", "verdict", "score",
            "hostname_status", "hostname_server", "hostname_title", "hostname_final_url",
            "ip_status", "ip_server", "ip_title", "ip_final_url",
            "reasons", "errors",
        ])
        for p in pairs:
            h, i = p.by_hostname, p.by_ip
            w.writerow([
                p.hostname, p.ip, p.verdict, p.score,
                h.status, h.server, h.title, h.final_url,
                i.status, i.server, i.title, i.final_url,
                "; ".join(p.reasons),
                "; ".join(e for e in (h.error, i.error) if e),
            ])
    return path


def read_results(out_dir: Path) -> list[Pair]:
    payload = json.loads((out_dir / "results.json").read_text())
    return [
        Pair(
            hostname=raw["hostname"],
            ip=raw["ip"],
            by_hostname=Capture(**raw["by_hostname"]),
            by_ip=Capture(**raw["by_ip"]),
            verdict=raw["verdict"],
            reasons=raw["reasons"],
            score=raw["score"],
        )
        for raw in payload["pairs"]
    ]

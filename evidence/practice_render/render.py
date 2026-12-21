"""Assemble the self-contained HTML evidence packet."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .data import build_rows
from .sections import (
    drift_block,
    drift_section,
    extended_section,
    findings_section,
    notes_section,
    summary_section,
    supporting_section,
)
from .text import esc, parse_ts, prose_ts

CSS_PATH = Path(__file__).resolve().parent / "assets" / "packet.css"
TITLE = "Practice Trust Lab: evidence run"


def read_css(path: Path | None = None) -> str:
    return (path or CSS_PATH).read_text(encoding="utf-8")


def run_id(collected_iso: object) -> str:
    """Short id for the run, for example PTL-20261211-1810."""
    dt = parse_ts(collected_iso)
    return "PTL-" + (dt.strftime("%Y%m%d-%H%M") if dt else str(collected_iso))


def _title_block(snap: dict[str, Any], collected_prose: str) -> str:
    return f"""<body>
<a class="skip-link" href="#main">Skip to the findings</a>
<div class="sheet">

  <div class="title-block">
    <h1>{esc(TITLE)}</h1>
    <p class="standfirst">Synthetic data. No real patient information.</p>
    <dl class="kvb">
      <div><dt>Run date</dt><dd>{esc(collected_prose)}</dd></div>
      <div><dt>Lab domain</dt><dd>{esc(snap.get("lab"))}</dd></div>
      <div><dt>Collector</dt><dd>{esc(snap.get("collector"))}</dd></div>
      <div><dt>Run ID</dt><dd>{esc(run_id(snap.get("collected_at", "")))}</dd></div>
    </dl>
  </div>"""


def render(
    snap: dict[str, Any],
    *,
    now: datetime | None = None,
    ledger_head: dict[str, Any] | None = None,
    extended: bool = False,
) -> str:
    """Render a snapshot dict to a single self-contained HTML document.

    `now` is injectable so golden tests can pin the "Generated" timestamp.
    `ledger_head` (from `practice_evidence.ledger.head_summary`) adds the evidence
    ledger head to the footer; omit it for snapshots that are not from this ledger.
    `extended` adds the appendix of extended checks. It is off by default.
    """
    collected = snap.get("collected_at", "")
    collected_prose = prose_ts(collected)
    generated_at = now or datetime.now(timezone.utc)
    generated = generated_at.strftime("%d %b %Y, %H:%M UTC").lstrip("0")

    rows = build_rows(snap)
    core = [r for r in rows if not r["extended"]]
    extra = [r for r in rows if r["extended"]]

    parts = [
        _title_block(snap, collected_prose),
        '<main id="main">',
        summary_section(core, extra, extended),
        findings_section(core),
        drift_section(drift_block(snap.get("drift", {}), collected_prose)),
        supporting_section(snap),
        notes_section(snap, collected, generated, ledger_head),
    ]
    if extended and extra:
        parts.append(extended_section(extra))
    body = "\n\n".join(parts)

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(TITLE)} &middot; {esc(snap.get("lab"))}</title>
<style>
{read_css()}</style>
</head>
{body}
</main>

</div>
</body>
</html>
"""

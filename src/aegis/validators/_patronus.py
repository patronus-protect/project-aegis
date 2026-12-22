"""Shared code of the Patronus validators, which scan with Patronus Ark Core on the local CPU."""

from collections.abc import Iterable, Mapping
from typing import Any

SENSITIVE_DATA_DETECTED = "SENSITIVE_DATA_DETECTED"


def ark() -> Any:
    """Import ``patronus_ark_core`` (the optional ``patronus`` extra), or raise an install hint."""
    try:
        import patronus_ark_core.presets  # pyright: ignore[reportMissingImports]
    except ModuleNotFoundError as exc:
        if (exc.name or "").split(".")[0] != "patronus_ark_core":
            raise
        raise ImportError("The Patronus validators need: pip install 'sap-aegis[patronus]'") from exc
    return patronus_ark_core


def privacy_findings(reports: Iterable[Mapping[str, Any]]) -> dict[str, list[str]]:
    """The categories and labels found, sorted, never the matched text; empty if none."""
    found = {(r["category"], s["label"]) for report in reports for r in report["native"] for s in r["evidence_spans"]}
    return {"categories": sorted({c for c, _ in found}), "labels": sorted({lb for _, lb in found})} if found else {}

"""Redact personal data and secrets with Patronus Ark Core (optional ``patronus`` extra)."""

import asyncio
from collections.abc import Mapping, Sequence
from typing import Any

from aegis.metadata import GuardMetadata
from aegis.validators import BaseMutationValidator, ContentView, FailedResult, ItemEdit, PassedResult, ValidationResult
from aegis.validators._patronus import SENSITIVE_DATA_DETECTED, ark, privacy_findings


class PatronusPrivacyRedactor(BaseMutationValidator):
    """Replace findings with placeholders such as ``[EMAIL]``, part by part.

    ``mutate`` scans again instead of keeping what ``validate`` found, so no sensitive text is held.
    A value split across two parts is not found.
    """

    ERROR_CODE = SENSITIVE_DATA_DETECTED

    def __init__(self, categories: Sequence[str] = ("pii", "dlp")) -> None:
        self._scanner = ark().presets.shared_scanner(ark().presets.privacy_config(categories))

    async def _scan(self, view: ContentView) -> list[tuple[str, str, Mapping[str, Any]]]:
        items = [i for i in view.items if i.value.strip()]
        return [(i.id, i.value, await asyncio.to_thread(self._scanner.scan, i.value)) for i in items]

    async def validate(self, view: ContentView, metadata: GuardMetadata | None = None) -> ValidationResult:
        details = privacy_findings(report for _, _, report in await self._scan(view))
        if not details:
            return PassedResult()
        return FailedResult(error_message="Text failed a Patronus check.", error_code=self.ERROR_CODE, details=details)

    async def mutate(
        self, view: ContentView, metadata: GuardMetadata | None = None, validation_failure: FailedResult | None = None
    ) -> list[ItemEdit]:
        redacted = [(item_id, value, ark().redact(value, report)) for item_id, value, report in await self._scan(view)]
        return [ItemEdit(item_id, new) for item_id, value, new in redacted if new != value]

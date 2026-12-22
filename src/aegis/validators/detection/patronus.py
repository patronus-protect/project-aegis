"""Patronus checks: personal data and secrets, prompt attacks, shell commands and unsafe content.

They scan with Patronus Ark Core on the local CPU and need the optional ``patronus`` extra. Models
are downloaded once when a check is built (``download="never"`` works offline). Checks with the
same options share one scanner per process, and scans run in a worker thread.
"""

import asyncio
from collections.abc import Mapping, Sequence
from typing import Any, ClassVar, Literal

from aegis.metadata import GuardMetadata
from aegis.validators import BaseValidator, ContentView, FailedResult, PassedResult, ValidationResult
from aegis.validators._patronus import SENSITIVE_DATA_DETECTED, ark, privacy_findings

Download = Literal["missing", "never"]


class _PatronusCheck(BaseValidator):
    """Scan ``view.render()``; fail with ``ERROR_CODE`` and the detected classes in ``details``."""

    ERROR_CODE: ClassVar[str]

    def __init__(self, config: Mapping[str, Any]) -> None:
        self._scanner = ark().presets.shared_scanner(config)

    def _findings(self, report: Mapping[str, Any]) -> dict[str, list[str]]:
        classes = ark().presets.detected(report)
        return {"classes": classes} if classes else {}

    async def validate(self, view: ContentView, metadata: GuardMetadata | None = None) -> ValidationResult:
        text = view.render()
        details = self._findings(await asyncio.to_thread(self._scanner.scan, text)) if text.strip() else {}
        if not details:
            return PassedResult()
        return FailedResult(error_message="Text failed a Patronus check.", error_code=self.ERROR_CODE, details=details)


class PatronusPrivacyCheck(_PatronusCheck):
    """Personal data (``"pii"``) and secrets (``"dlp"``), found by rules; nothing is downloaded."""

    ERROR_CODE = SENSITIVE_DATA_DETECTED

    def __init__(self, categories: Sequence[str] = ("pii", "dlp")) -> None:
        super().__init__(ark().presets.privacy_config(categories))

    def _findings(self, report: Mapping[str, Any]) -> dict[str, list[str]]:
        return privacy_findings([report])


class PatronusSecurityCheck(_PatronusCheck):
    """Prompt attacks; ``classes=None`` checks all but ``"exfiltration"``. ``wolf``: Ark L1 -> Wolf Edge.

    ``l1_cuts`` sets Ark L1's cuts in front of Wolf Edge: ``"fast"`` hands Wolf the fewest texts,
    ``"default"`` and ``"hard"`` let Wolf read more and catch more attacks. Used only with Wolf and injection.
    """

    ERROR_CODE = "PROMPT_ATTACK_DETECTED"

    def __init__(
        self,
        classes: Sequence[str] | None = None,
        *,
        wolf: bool = True,
        l1_cuts: Literal["fast", "default", "hard"] = "fast",
        download: Download = "missing",
    ) -> None:
        presets = ark().presets
        classes = presets.DEFAULT_SECURITY_CLASSES if classes is None else classes
        chosen = presets.check_classes(classes, presets.SECURITY_CLASSES)
        cuts = l1_cuts if wolf and "injection" in chosen else "default"
        super().__init__(presets.security_config(chosen, wolf=wolf, l1_cuts=cuts, download=download))


class PatronusModerationCheck(_PatronusCheck):
    """Toxic language and harmful content. ``tiger_guard``: Tiger Guard checks unclear cases."""

    ERROR_CODE = "UNSAFE_CONTENT_DETECTED"

    def __init__(
        self,
        classes: Sequence[str] = ("toxic_language", "harmful_content"),
        *,
        tiger_guard: bool = True,
        download: Download = "missing",
    ) -> None:
        presets = ark().presets
        chosen = presets.check_classes(classes, presets.MODERATION_CLASSES)
        super().__init__(presets.moderation_config(chosen, tiger_guard=tiger_guard, download=download))


class PatronusShellCheck(_PatronusCheck):
    """Shell commands judged by Cat, one per part; ``ask`` fails like ``block``."""

    ERROR_CODE = "SHELL_COMMAND_BLOCKED"

    def __init__(self, *, download: Download = "missing") -> None:
        super().__init__(ark().presets.shell_config(download=download))

    async def validate(self, view: ContentView, metadata: GuardMetadata | None = None) -> ValidationResult:
        verdicts = [
            await asyncio.to_thread(self._scanner.shell_verdict, i.value) for i in view.items if i.value.strip()
        ]
        held = [v for v in verdicts if v["decision"] != "allow"]
        if not held:
            return PassedResult()
        # Without a policy hit the command model decided alone: name it.
        reasons = sorted(
            {p["id"] for v in held for p in v["policies"]} | {v["model"]["id"] for v in held if not v["policies"]}
        )
        decision = "block" if any(v["decision"] == "block" for v in held) else "ask"
        return FailedResult(
            error_message="Shell command needs approval.",
            error_code=self.ERROR_CODE,
            details={"decision": decision, "reasons": reasons},
        )

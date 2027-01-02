"""Evidence-backed findings returned by analysis tools.

Every finding carries a Wireshark display filter whose match count equals
``evidence.frame_count``, so an engineer can paste the filter into Wireshark
and see exactly the frames the claim is based on.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

Severity = Literal["info", "warning", "critical"]
Confidence = Literal["exact", "high", "heuristic", "low"]

MAX_EXAMPLE_FRAMES = 5


@dataclass(frozen=True, slots=True)
class Evidence:
    display_filter: str
    frame_count: int
    example_frames: tuple[int, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "display_filter": self.display_filter,
            "frame_count": self.frame_count,
            "example_frames": list(self.example_frames),
        }


@dataclass(frozen=True, slots=True)
class Finding:
    id: str
    severity: Severity
    category: str
    title: str
    confidence: Confidence
    evidence: Evidence
    subject: str | None = None
    metrics: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "severity": self.severity,
            "category": self.category,
            "subject": self.subject,
            "title": self.title,
            "confidence": self.confidence,
            "metrics": dict(self.metrics),
            "evidence": self.evidence.to_dict(),
        }


SEVERITY_ORDER = {"critical": 0, "warning": 1, "info": 2}


# Frames that the radio received with a wrong checksum.
DAMAGED_FRAMES = "radiotap.flags.badfcs == 1"


def sort_findings(findings: list[Finding], damaged_frames: int = 0) -> list[dict[str, Any]]:
    """Most severe first, then by subject for stable output.

    When the capture has damaged frames, and the findings were made without them,
    the display filters leave them out too, so that the counts still match.
    """
    ordered = sorted(
        findings,
        key=lambda item: (SEVERITY_ORDER[item.severity], item.subject or "", item.id),
    )
    results = [item.to_dict() for item in ordered]
    if damaged_frames:
        for result in results:
            evidence = result["evidence"]
            evidence["display_filter"] = f"({evidence['display_filter']}) && !({DAMAGED_FRAMES})"
    return results

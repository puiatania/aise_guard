"""Core domain schemas for the AISE-Guard Tier-A prototype.

These dataclasses are the runtime instantiation of the UML class diagram
(diagrams/03_class_domain_model.puml). They are intentionally dependency-free
(standard library only) so that the detection segments can be unit-tested in
isolation by the CI workflow.

Dissertation mapping: Chapter 9 (framework), Chapter 10 (application).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List


class Quadrant(str, Enum):
    """The dual-axis (intent x provenance) 2x2 verdict primitive."""
    A = "benign_human"
    B = "benign_ai"
    C = "malicious_human"
    D = "malicious_ai"


class RiskBand(str, Enum):
    LOW = "low"          # 0-24
    MEDIUM = "medium"    # 25-49
    HIGH = "high"        # 50-74
    CRITICAL = "critical"  # 75-100


# Rule severity weights used by the fusion layer (L7-L8).
SEVERITY_WEIGHT: Dict[str, int] = {"low": 5, "medium": 15, "high": 35, "critical": 100}


@dataclass
class RuleFiring:
    rule_id: str
    severity: str          # low | medium | high | critical
    axis: str              # intent | provenance | joint
    message: str
    evidence: Dict = field(default_factory=dict)


@dataclass
class Verdict:
    quadrant: Quadrant
    label: str
    intent_prob: float
    provenance_prob: float
    confidence: float
    uncertainty_flag: bool


@dataclass
class RiskBreakdown:
    risk_score: int        # 0-100
    risk_band: RiskBand
    breakdown: Dict[str, float] = field(default_factory=dict)


@dataclass
class FusionInput:
    """The structured payload received by the fusion module at runtime."""
    intent_calib: float            # P(malicious), calibrated
    provenance_calib: float        # P(AI-generated), calibrated
    rule_firings: List[RuleFiring] = field(default_factory=list)
    url_risk: float = 0.0          # max URL-feature risk in sample
    metadata_risk: float = 0.0     # composite of metadata flags
    persuasion_density: float = 0.0  # composite of manipulation-principle flags


@dataclass
class AnalysisResult:
    verdict: Verdict
    risk: RiskBreakdown

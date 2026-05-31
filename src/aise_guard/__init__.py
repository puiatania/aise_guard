"""AISE-Guard: Tier-A research prototype (testable segments).

Detection Framework for AI-Generated Social Engineering Attacks.
This is the CI-testable slice of the full Tier-A package: schemas, the
dual-axis fusion layer (L7-L8), lexical URL features (L3), and the
deterministic rule engine (L4).
"""
from aise_guard.schemas import (
    AnalysisResult, FusionInput, Quadrant, RiskBand, RiskBreakdown,
    RuleFiring, Verdict,
)
from aise_guard.fusion import fuse, assign_quadrant, risk_band_for

__version__ = "0.1.0"
__all__ = [
    "AnalysisResult", "FusionInput", "Quadrant", "RiskBand", "RiskBreakdown",
    "RuleFiring", "Verdict", "fuse", "assign_quadrant", "risk_band_for",
]

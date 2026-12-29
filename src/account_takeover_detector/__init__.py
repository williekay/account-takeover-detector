"""Explainable login risk scoring for account-takeover detection."""

from .detector import (
    Assessment, LoginEvent, LoginRiskScorer, Metrics, RiskConfig, Signal,
    evaluate, haversine_km,
)
from .synth import SyntheticDataset, generate

__all__ = [
    "Assessment", "LoginEvent", "LoginRiskScorer", "Metrics", "RiskConfig",
    "Signal", "SyntheticDataset", "evaluate", "generate", "haversine_km",
]
__version__ = "0.1.0"

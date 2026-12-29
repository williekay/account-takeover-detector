"""Explainable login risk scoring for account-takeover detection."""

from .detector import (
    Assessment, LoginEvent, LoginRiskScorer, Metrics, RiskConfig, Signal,
    evaluate, haversine_km,
)
from .synth import SyntheticDataset, generate

from .config import AppConfig
from .errors import AppError, ConflictError, NotFoundError, ValidationError
from .repository import TakeoverRepository
from .service import TakeoverService

__all__ = [
    "AppConfig", "AppError", "ConflictError", "NotFoundError", "TakeoverRepository", "TakeoverService", "ValidationError",
    "Assessment", "LoginEvent", "LoginRiskScorer", "Metrics", "RiskConfig",
    "Signal", "SyntheticDataset", "evaluate", "generate", "haversine_km",
]
__version__ = "0.2.0"

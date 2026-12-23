"""Builds the layers that are switched on. The API and the benchmark both use this."""

from app.config import Policy
from app.layers.base import Layer
from app.layers.classifier import Backend, ClassifierLayer, HFBackend
from app.layers.rules import RulesLayer


def build_layers(policy: Policy, backend: Backend | None = None) -> list[Layer]:
    """The input layers in the order they run. `backend` replaces the classifier's model."""
    layers: list[Layer] = []
    if policy.layers.rules:
        layers.append(RulesLayer(policy.thresholds))
    if policy.layers.classifier:
        settings = policy.classifier
        layers.append(
            ClassifierLayer(policy.thresholds, settings.model, backend or HFBackend(settings))
        )
    return layers

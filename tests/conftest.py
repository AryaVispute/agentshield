import pytest

from app.layers.classifier import HFBackend
from tests.fakes import FakeBackend


@pytest.fixture(autouse=True)
def no_real_model(request, monkeypatch):
    """Every test except the slow ones gets the fake model in place of the real one."""
    if request.node.get_closest_marker("slow"):
        return
    fake = FakeBackend()
    monkeypatch.setattr(HFBackend, "load", lambda self: setattr(self, "window_tokens", 510))
    monkeypatch.setattr(HFBackend, "encode", lambda self, text: fake.encode(text))
    monkeypatch.setattr(
        HFBackend, "attack_probabilities", lambda self, w: fake.attack_probabilities(w)
    )

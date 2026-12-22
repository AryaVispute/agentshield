import pytest

from app.layers.base import Layer
from app.models import ContentType, ScanContext, ScanOutcome, Source, Verdict

CONTEXT = ScanContext(source=Source.DOCUMENT, content_type=ContentType.HTML)


class FakeLayer(Layer):
    name = "fake"

    def scan(self, text, context):
        return ScanOutcome(
            verdict=Verdict.FLAG,
            risk_score=0.6,
            reason=f"{text} {context.source} {context.content_type}",
        )


class CrashingLayer(Layer):
    name = "crashing"

    def scan(self, text, context):
        raise RuntimeError("secret user text")


class NoneLayer(Layer):
    name = "none"

    def scan(self, text, context):
        return None


def test_layer_is_abstract():
    with pytest.raises(TypeError):
        Layer()


def test_scan_receives_text_and_context():
    result = FakeLayer().run("hello", CONTEXT)
    assert result.reason == "hello document html"
    assert result.verdict == Verdict.FLAG
    assert result.risk_score == 0.6
    assert result.latency_ms >= 0


@pytest.mark.parametrize("layer", [CrashingLayer(), NoneLayer()])
def test_broken_layer_fails_closed(layer, caplog):
    result = layer.run("hello", CONTEXT)
    assert result.verdict == Verdict.BLOCK
    assert result.risk_score == 1.0
    assert "crashed" in result.reason
    assert "secret user text" not in caplog.text + result.reason

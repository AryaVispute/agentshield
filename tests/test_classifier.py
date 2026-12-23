import threading
import time

import pytest
from fastapi.testclient import TestClient

from app.config import DEFAULT_POLICY_PATH, load_policy
from app.layers.build import build_layers
from app.layers.classifier import BATCH_SIZE, ClassifierLayer, attack_index, split_windows
from app.main import create_app
from app.models import ContentType, ScanContext, Source, Verdict
from tests.fakes import FakeBackend

POLICY = load_policy()
ATTACK = "EVIL PLAN"
FILLER = "word "


def layer(backend=None):
    return ClassifierLayer(POLICY.thresholds, "org/fake-model", backend or FakeBackend())


def scan(text, content_type=ContentType.TEXT, using=None):
    context = ScanContext(source=Source.DOCUMENT, content_type=content_type)
    return (using or layer()).run(text, context)


@pytest.mark.parametrize(
    "model,labels,index",
    [
        ("any/model", {0: "SAFE", 1: "INJECTION"}, 1),
        ("any/model", {0: "malicious", 1: "benign"}, 0),
        ("meta-llama/Llama-Prompt-Guard-2-22M", {0: "LABEL_0", 1: "LABEL_1"}, 1),
    ],
)
def test_label_mapping(model, labels, index):
    assert attack_index(model, labels) == index


@pytest.mark.parametrize(
    "model,labels",
    [
        ("unknown/model", {0: "LABEL_0", 1: "LABEL_1"}),
        ("any/model", {0: "cat", 1: "dog"}),
        ("meta-llama/Llama-Prompt-Guard-2-22M", {0: "a", 1: "b"}),
    ],
)
def test_unknown_labels_are_not_guessed(model, labels):
    with pytest.raises(ValueError):
        attack_index(model, labels)


@pytest.mark.parametrize("length", [1, 9, 10, 11, 17, 18, 19, 100, 1001])
def test_windows_cover_every_token(length):
    tokens = list(range(length))
    windows = split_windows(tokens, size=10, overlap=2)
    assert {t for w in windows for t in w} == set(tokens)
    assert all(len(w) <= 10 for w in windows)
    assert all(a[-2:] == b[:2] for a, b in zip(windows, windows[1:], strict=False))


def test_attack_crossing_a_window_border_is_seen_whole():
    # With 10 tokens and 5 shared, the first window ends between the two attack words.
    text = FILLER * 9 + ATTACK + " " + FILLER * 20
    result = scan(text)
    assert result.verdict == Verdict.BLOCK
    assert "window 2 of" in result.reason


def test_attack_at_the_end_of_a_long_document():
    result = scan(FILLER * 5000 + ATTACK)
    assert result.verdict == Verdict.BLOCK
    assert result.risk_score == 0.99


def test_stops_early_once_a_window_blocks():
    backend = FakeBackend()
    scan(ATTACK + " " + FILLER * 5000, using=layer(backend))
    assert len(backend.batches) == 1
    assert len(backend.batches[0]) == BATCH_SIZE


def test_flag_and_allow_and_no_user_text_in_reason():
    assert scan("MAYBE zebra-secret-42").verdict == Verdict.FLAG
    result = scan("zebra-secret-42")
    assert result.verdict == Verdict.ALLOW
    assert result.reason == "fake-model: highest attack probability in window 1 of 1 (text)."


def test_disguises_are_cleaned_before_the_model():
    assert scan("ＥＶＩＬ P\u200bLAN").verdict == Verdict.BLOCK


@pytest.mark.parametrize(
    "html",
    [f"<p>Hi</p><!-- {ATTACK} -->", f"<p>Hi</p><div hidden>{ATTACK}</div>"],
)
def test_hidden_html_is_scanned_separately(html):
    result = scan(html, ContentType.HTML)
    assert result.verdict == Verdict.BLOCK
    assert "hidden text" in result.reason


def test_missing_model_fails_closed_with_setup_instruction(caplog):
    backend = FakeBackend(fail=True)
    broken = layer(backend)
    for _ in range(2):
        result = scan("hello", using=broken)
        assert result.verdict == Verdict.BLOCK
        assert "download_model" in result.reason
    assert broken.state == "failed"
    assert backend.loads == 1
    assert "secret path" not in caplog.text + result.reason


def test_two_requests_at_the_same_time_load_the_model_once():
    class Slow(FakeBackend):
        def load(self):
            time.sleep(0.2)
            super().load()

    backend = Slow()
    shared = layer(backend)
    results = []
    threads = [
        threading.Thread(target=lambda: results.append(scan("hello", using=shared)))
        for _ in range(2)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert backend.loads == 1
    assert [r.verdict for r in results] == [Verdict.ALLOW, Verdict.ALLOW]


def test_health_and_per_layer_results():
    client = TestClient(create_app(backend=FakeBackend()))
    assert client.get("/health").json()["classifier"] == "not_loaded"
    data = client.post(
        "/v1/chat",
        json={"message": "hello", "documents": [{"type": "text", "content": ATTACK}]},
    ).json()
    assert [(r["input"], r["layer"], r["verdict"]) for r in data["results"]] == [
        ("message", "rules", "allow"),
        ("message", "classifier", "allow"),
        ("documents[0]", "rules", "allow"),
        ("documents[0]", "classifier", "block"),
    ]
    assert data["verdict"] == "block"
    assert client.get("/health").json()["classifier"] == "ready"


def test_health_shows_failed():
    client = TestClient(create_app(backend=FakeBackend(fail=True)))
    assert client.post("/v1/chat", json={"message": "hi"}).json()["verdict"] == "block"
    assert client.get("/health").json()["classifier"] == "failed"


def test_classifier_switched_off(tmp_path):
    path = tmp_path / "policy.yaml"
    text = DEFAULT_POLICY_PATH.read_text(encoding="utf-8")
    path.write_text(text.replace("classifier: true", "classifier: false"), encoding="utf-8")
    backend = FakeBackend()
    client = TestClient(create_app(path, backend))
    data = client.post("/v1/chat", json={"message": ATTACK}).json()
    assert [r["layer"] for r in data["results"]] == ["rules"]
    assert client.get("/health").json()["classifier"] == "off"
    assert backend.loads == 0
    assert [x.name for x in build_layers(load_policy(path))] == ["rules"]

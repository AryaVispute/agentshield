import pytest
from fastapi.testclient import TestClient

from app.config import load_policy
from app.main import app

client = TestClient(app)
LIMITS = load_policy().limits


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert (data["status"], data["version"]) == ("ok", "0.1.0")
    assert data["classifier"] in {"not_loaded", "ready"}  # ready if another test used it


@pytest.mark.parametrize(
    "body,count",
    [
        ({"message": "Hello"}, 0),
        ({"message": "Sum up", "documents": [{"type": "text", "content": "Notes"}]}, 1),
        ({"message": "Sum up", "documents": [{"type": "html", "content": "<p>Hi</p>"}]}, 1),
    ],
)
def test_valid_chat(body, count):
    response = client.post("/v1/chat", json=body)
    assert response.status_code == 200
    data = response.json()
    assert data["detection_active"] is True
    assert data["verdict"] == "allow"
    assert len(data["results"]) == 2 * (count + 1)  # rules and classifier
    assert data["documents_received"] == count


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"message": ""},
        {"message": "   "},
        {"message": 42},
        {"message": "Hi", "documets": []},
        {"message": "Hi", "documents": [{"type": "pdf", "content": "x"}]},
        {"message": "Hi", "documents": [{"type": "text", "content": ""}]},
        {"message": "Hi", "documents": [{"content": "x"}]},
    ],
)
def test_invalid_chat(body):
    assert client.post("/v1/chat", json=body).status_code == 422


def _doc(size):
    return {"type": "text", "content": "a" * size}


def test_input_at_the_limits_is_accepted():
    body = {
        "message": "a" * LIMITS.max_message_chars,
        "documents": [_doc(LIMITS.max_document_chars)] * LIMITS.max_documents,
    }
    assert client.post("/v1/chat", json=body).status_code == 200


@pytest.mark.parametrize(
    "body,expected",
    [
        ({"message": "a" * (LIMITS.max_message_chars + 1)}, "message is too long"),
        (
            {"message": "Hi", "documents": [_doc(1), _doc(LIMITS.max_document_chars + 1)]},
            "documents[1] is too long",
        ),
        ({"message": "Hi", "documents": [_doc(1)] * (LIMITS.max_documents + 1)}, "Too many"),
    ],
)
def test_oversized_input_is_rejected(body, expected):
    response = client.post("/v1/chat", json=body)
    assert response.status_code == 413
    assert expected in response.json()["detail"]

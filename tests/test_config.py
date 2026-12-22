import pytest

from app.config import DEFAULT_POLICY_PATH, PolicyError, load_policy
from app.main import create_app

GOOD = DEFAULT_POLICY_PATH.read_text(encoding="utf-8")


def test_shipped_policy_is_valid():
    assert load_policy(DEFAULT_POLICY_PATH).layers.llm_judge is False


@pytest.mark.parametrize(
    "old,new",
    [
        ("flag: 0.5", "flag: 0.9"),  # flag above block
        ("block: 0.8", "block: 1.5"),  # out of range
        ("rules: true", "rulez: true"),  # misspelled key
        ("rules: true", "rules: maybe"),  # not true or false
        ("max_documents: 5", "max_documents: -1"),
        ("max_message_chars: 10000", "max_message_chars: 0"),
        ("limits:", "limits: ["),  # broken YAML
    ],
)
def test_broken_policy_stops_the_app(tmp_path, old, new):
    assert old in GOOD
    path = tmp_path / "policy.yaml"
    path.write_text(GOOD.replace(old, new), encoding="utf-8")
    with pytest.raises(PolicyError):
        create_app(path)


@pytest.mark.parametrize("content", ["", "just a string"])
def test_empty_or_wrong_policy(tmp_path, content):
    path = tmp_path / "policy.yaml"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(path)


def test_missing_policy(tmp_path):
    with pytest.raises(PolicyError):
        load_policy(tmp_path / "nope.yaml")

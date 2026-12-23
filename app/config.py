"""Loads and validates policy.yaml."""

import os
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "policy.yaml"


class PolicyError(Exception):
    """policy.yaml is missing or wrong. The app must not start."""


class _Strict(BaseModel):
    # forbid: a misspelled key is an error. strict: "yes please" is not a bool.
    model_config = ConfigDict(extra="forbid", strict=True)


class LayerSwitches(_Strict):
    rules: bool
    classifier: bool
    output_check: bool
    llm_judge: bool


class Thresholds(_Strict):
    flag: float = Field(ge=0, le=1)
    block: float = Field(ge=0, le=1)

    @model_validator(mode="after")
    def flag_below_block(self):
        if self.flag >= self.block:
            raise ValueError("flag must be lower than block")
        return self


class Limits(_Strict):
    max_message_chars: int = Field(gt=0)
    max_document_chars: int = Field(gt=0)
    max_documents: int = Field(ge=0)


class ClassifierSettings(_Strict):
    model: str = Field(min_length=1)
    revision: str = Field(pattern=r"^[0-9a-f]{40}$")  # a full commit id, so it cannot move


class Policy(_Strict):
    layers: LayerSwitches
    classifier: ClassifierSettings
    thresholds: Thresholds
    limits: Limits


def load_policy(path: Path | str | None = None) -> Policy:
    path = Path(path or os.getenv("AGENTSHIELD_POLICY") or DEFAULT_POLICY_PATH)
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        return Policy.model_validate(data)
    except (OSError, UnicodeDecodeError, yaml.YAMLError, ValidationError) as error:
        raise PolicyError(f"Invalid policy file {path}: {error}") from error

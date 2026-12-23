"""Downloads classifier models into the Hugging Face cache, outside this repository.

uv run python -m scripts.download_model            # the model set in policy.yaml
uv run python -m scripts.download_model MODEL REVISION

Gated models (Llama) need approved access and a saved login. The token is read by the
huggingface_hub library; this script never handles or prints it.
"""

import argparse

from huggingface_hub import snapshot_download
from huggingface_hub.errors import GatedRepoError, HfHubHTTPError

from app.config import load_policy

FILES = ["*.json", "*.safetensors", "*.model", "*.txt", "LICENSE*", "*.md"]


def download(model: str, revision: str) -> bool:
    try:
        path = snapshot_download(
            model, revision=revision, allow_patterns=FILES, ignore_patterns=["onnx/*"]
        )
    except GatedRepoError:
        print(f"NO ACCESS: {model}. Request it on https://huggingface.co/{model}")
        return False
    except HfHubHTTPError as error:
        print(f"FAILED: {model}: HTTP {error.response.status_code}")
        return False
    print(f"OK: {model} @ {revision} -> {path}")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model", nargs="?")
    parser.add_argument("revision", nargs="?")
    args = parser.parse_args()
    if bool(args.model) != bool(args.revision):
        parser.error("give both MODEL and REVISION, or neither")
    if args.model:
        return 0 if download(args.model, args.revision) else 1
    chosen = load_policy().classifier
    return 0 if download(chosen.model, chosen.revision) else 1


if __name__ == "__main__":
    raise SystemExit(main())

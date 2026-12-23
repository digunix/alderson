"""Download verified Alderson ONNX model bundles from Hugging Face Hub."""

from __future__ import annotations

import argparse
from pathlib import Path

from huggingface_hub import snapshot_download


def download_bundle(repo_id: str = "divergentlabsxyz/alderson", out_dir: str | Path = "models/alderson") -> Path:
    """Download the `onnx/` model bundle from Hugging Face Hub into `out_dir`."""
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    snapshot_download(
        repo_id=repo_id,
        allow_patterns=["onnx/*"],
        local_dir=str(target),
    )
    return target / "onnx"


def main() -> None:
    parser = argparse.ArgumentParser(description="Download Alderson ONNX bundle from Hugging Face Hub")
    parser.add_argument("--repo", default="divergentlabsxyz/alderson", help="Hugging Face model repository ID")
    parser.add_argument("--out", default="models/alderson", help="Local target directory")
    args = parser.parse_args()
    bundle = download_bundle(repo_id=args.repo, out_dir=args.out)
    print(f"Downloaded Alderson ONNX bundle -> {bundle}")


if __name__ == "__main__":
    main()

"""Prepare the Phase 7 datasets: python -m ml.datasets.benchmarks prepare --out DIR.

For each dataset (``--dataset`` repeats; all three by default) it writes
``DIR/<dataset>/manifest.json``, ``quality.json`` and ``splits.json``. The files are
deterministic: preparing twice must give identical bytes (``--check`` compares with the
files already in DIR instead of writing, and fails on any difference).

Public copies are read from ``ADIS_PUBLIC_DATASETS_DIR``. Exit codes: 0 success,
1 ``--check`` found a difference, 2 error.
"""

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from pydantic import BaseModel

from ml.datasets.benchmarks.common import DatasetError
from ml.datasets.benchmarks.prepare import (
    Prepared,
    prepare_cicids2017,
    prepare_lab,
    prepare_lab_v2,
    prepare_nsl_kdd,
    public_root,
)

DATASETS = ("adis_lab_v1", "nsl_kdd", "cicids2017")
"""The Phase 7 datasets (the default); ``adis_lab_v2`` is prepared only when named."""
NAMED_ONLY = ("adis_lab_v2",)


def _json(value: BaseModel | Sequence[BaseModel]) -> str:
    if isinstance(value, BaseModel):
        document: object = value.model_dump(mode="json")
    else:
        document = [item.model_dump(mode="json") for item in value]
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def documents(prepared: Prepared) -> dict[str, str]:
    """The three JSON documents of a prepared dataset."""
    return {
        "manifest.json": _json(prepared.manifest),
        "quality.json": _json(prepared.quality),
        "splits.json": _json(prepared.split),
    }


def prepare(name: str) -> Prepared:
    """Prepare one dataset by name."""
    if name == "adis_lab_v1":
        return prepare_lab()[0]
    if name == "adis_lab_v2":
        return prepare_lab_v2()[0]
    if name == "nsl_kdd":
        return prepare_nsl_kdd(public_root())[0]
    return prepare_cicids2017(public_root())[0]


def main(argv: Sequence[str] | None = None) -> int:
    """Run the ``prepare`` command; see the module docstring."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("prepare", help="Write manifests, audits and splits")
    command.add_argument("--out", type=Path, required=True)
    command.add_argument("--dataset", action="append", choices=(*DATASETS, *NAMED_ONLY))
    command.add_argument("--check", action="store_true", help="Compare instead of writing")
    args = parser.parse_args(argv)
    different = False
    try:
        for name in args.dataset or DATASETS:
            produced = documents(prepare(name))
            directory = args.out / name
            for file_name, content in produced.items():
                target = directory / file_name
                if args.check:
                    same = target.is_file() and target.read_text(encoding="utf-8") == content
                    different |= not same
                    print(f"{name}/{file_name}: {'identical' if same else 'DIFFERENT'}")  # noqa: T201
                else:
                    directory.mkdir(parents=True, exist_ok=True)
                    target.write_text(content, encoding="utf-8")
                    print(f"{name}/{file_name}: written")  # noqa: T201
    except (DatasetError, ValueError, OSError) as error:
        print(f"error: {type(error).__name__}: {error}", file=sys.stderr)  # noqa: T201
        return 2
    return 1 if different else 0


if __name__ == "__main__":
    sys.exit(main())

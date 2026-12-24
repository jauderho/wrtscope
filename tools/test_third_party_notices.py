"""Tests of third_party_notices.py."""

from pathlib import Path

import pytest
from third_party_notices import (
    MAX_BYTES,
    Dep,
    Metadata,
    MissingLicence,
    closure,
    notices,
)


def dep(package: str, *kinds: str | None) -> Dep:
    return {"pkg": package, "dep_kinds": [{"kind": kind} for kind in kinds]}


def crates(root: Path) -> Metadata:
    """app -> a -> b (build), and app -> t for tests only."""
    for name in "abt":
        (root / name / "src").mkdir(parents=True)
    (root / "a" / "LICENSE-MIT").write_text("same text\n")
    (root / "b" / "src" / "COPYING").write_text("same text")
    (root / "b" / "NOTICE").write_text("only b")
    return {
        "packages": [
            {
                "id": name,
                "name": name,
                "version": "1.0.0",
                "license": "MIT",
                "manifest_path": str(root / name / "Cargo.toml"),
            }
            for name in ("app", "a", "b", "t")
        ],
        "resolve": {
            "root": "app",
            "nodes": [
                {"id": "app", "deps": [dep("a", None), dep("t", "dev")]},
                {"id": "a", "deps": [dep("b", "build", "dev")]},
                {"id": "b", "deps": []},
                {"id": "t", "deps": []},
            ],
        },
        "workspace_members": ["app"],
    }


def test_test_dependencies_and_the_package_itself_are_left_out(tmp_path: Path) -> None:
    assert closure(crates(tmp_path)) == {"a", "b"}


def test_a_text_is_written_once_with_all_its_origins(tmp_path: Path) -> None:
    text, summary = notices(crates(tmp_path), "some-target")
    assert text.count("same text") == 1
    assert "a 1.0.0: LICENSE-MIT\nb 1.0.0: src/COPYING\n" in text
    assert "only b" in text
    assert summary == "2 crates, 2 licence texts"


def test_a_crate_without_a_licence_file_stops_the_release(tmp_path: Path) -> None:
    metadata = crates(tmp_path)
    (tmp_path / "a" / "LICENSE-MIT").write_text("x" * (MAX_BYTES + 1))
    with pytest.raises(MissingLicence, match=r"no licence file in: a 1\.0\.0$"):
        notices(metadata, "some-target")

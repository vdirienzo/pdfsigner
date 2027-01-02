"""Tests for collision-safe output paths and atomic commit helpers."""

from __future__ import annotations

import os
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from pdfsigner.core.signer.output_paths import (
    commit_output,
    release_output_path,
    reserve_output_path,
    resolve_output_path,
)


class TestResolveOutputPath:
    def test_no_collision(self, tmp_path: Path):
        source = tmp_path / "document.pdf"
        source.write_bytes(b"%PDF-1.4")

        assert resolve_output_path(source) == tmp_path / "document_signed.pdf"

    def test_increments_on_existing_file(self, tmp_path: Path):
        source = tmp_path / "document.pdf"
        source.write_bytes(b"%PDF-1.4")
        (tmp_path / "document_signed.pdf").write_bytes(b"existing")
        (tmp_path / "document_signed (2).pdf").write_bytes(b"existing 2")

        assert resolve_output_path(source) == tmp_path / "document_signed (3).pdf"

    def test_overwrite_returns_base_even_if_existing(self, tmp_path: Path):
        source = tmp_path / "document.pdf"
        source.write_bytes(b"%PDF-1.4")
        existing = tmp_path / "document_signed.pdf"
        existing.write_bytes(b"existing")

        assert resolve_output_path(source, overwrite=True) == existing
        assert existing.read_bytes() == b"existing"

    def test_custom_suffix(self, tmp_path: Path):
        source = tmp_path / "doc.pdf"
        assert resolve_output_path(source, "_firmado") == tmp_path / "doc_firmado.pdf"

    def test_empty_suffix_raises(self, tmp_path: Path):
        source = tmp_path / "doc.pdf"
        with pytest.raises(ValueError, match="empty"):
            resolve_output_path(source, "")

    def test_unsafe_suffix_raises_value_error(self, tmp_path: Path):
        source = tmp_path / "doc.pdf"
        with pytest.raises(ValueError):
            resolve_output_path(source, "../evil")

    def test_casefold_collision(self, tmp_path: Path):
        source = tmp_path / "report.pdf"
        source.write_bytes(b"%PDF-1.4")
        (tmp_path / "REPORT_SIGNED.PDF").write_bytes(b"existing")

        assert resolve_output_path(source) == tmp_path / "report_signed (2).pdf"

    def test_symlink_counts_as_collision(self, tmp_path: Path):
        source = tmp_path / "doc.pdf"
        source.write_bytes(b"%PDF-1.4")
        target = tmp_path / "elsewhere.pdf"
        target.write_bytes(b"target")
        link = tmp_path / "doc_signed.pdf"
        link.symlink_to(target)

        resolved = resolve_output_path(source)
        assert resolved == tmp_path / "doc_signed (2).pdf"
        assert link.is_symlink()
        assert target.read_bytes() == b"target"

    def test_reserved_path_collision(self, tmp_path: Path):
        source = tmp_path / "doc.pdf"
        reserved: set[str] = set()
        first = reserve_output_path(source, reserved=reserved)

        assert resolve_output_path(source, reserved=reserved) == tmp_path / "doc_signed (2).pdf"
        release_output_path(first)

    def test_reserved_raw_path_string_collision(self, tmp_path: Path):
        source = tmp_path / "doc.pdf"
        existing = tmp_path / "doc_signed.pdf"
        existing.write_bytes(b"not used by resolve?")  # also tests FS collision
        reserved = {str(existing)}

        assert resolve_output_path(source, reserved=reserved) == tmp_path / "doc_signed (2).pdf"


class TestReserveOutputPath:
    def test_reserves_empty_placeholder(self, tmp_path: Path):
        source = tmp_path / "doc.pdf"
        source.write_bytes(b"%PDF-1.4")
        reserved: set[str] = set()

        output = reserve_output_path(source, reserved=reserved)

        assert output == tmp_path / "doc_signed.pdf"
        assert output.exists()
        assert output.stat().st_size == 0
        assert output.stat().st_mode & 0o077 == 0
        assert reserved
        release_output_path(output)
        assert not output.exists()
        assert not reserved

    def test_preexisting_target_preserved(self, tmp_path: Path):
        source = tmp_path / "doc.pdf"
        source.write_bytes(b"%PDF-1.4")
        existing = tmp_path / "doc_signed.pdf"
        existing.write_bytes(b"keep")

        output = reserve_output_path(source)

        assert output == tmp_path / "doc_signed (2).pdf"
        assert existing.read_bytes() == b"keep"
        release_output_path(output)

    def test_overwrite_returns_target_without_placeholder(self, tmp_path: Path):
        source = tmp_path / "doc.pdf"
        source.write_bytes(b"%PDF-1.4")
        existing = tmp_path / "doc_signed.pdf"
        existing.write_bytes(b"old")

        output = reserve_output_path(source, overwrite=True)

        assert output == existing
        assert existing.read_bytes() == b"old"
        release_output_path(output)
        assert existing.read_bytes() == b"old"

    def test_release_does_not_delete_foreign_file(self, tmp_path: Path):
        foreign = tmp_path / "foreign_signed.pdf"
        foreign.write_bytes(b"keep me")

        release_output_path(foreign)

        assert foreign.read_bytes() == b"keep me"

    def test_release_does_not_delete_symlink(self, tmp_path: Path):
        target = tmp_path / "target.pdf"
        target.write_bytes(b"target")
        link = tmp_path / "link_signed.pdf"
        link.symlink_to(target)

        release_output_path(link)

        assert link.is_symlink()
        assert target.read_bytes() == b"target"

    def test_release_does_not_delete_modified_placeholder(self, tmp_path: Path):
        source = tmp_path / "doc.pdf"
        source.write_bytes(b"%PDF-1.4")
        output = reserve_output_path(source)
        output.write_bytes(b"someone wrote here")

        release_output_path(output)

        assert output.read_bytes() == b"someone wrote here"
        output.unlink()

    def test_concurrent_reservation_has_single_winner_per_name(self, tmp_path: Path):
        source = tmp_path / "doc.pdf"
        source.write_bytes(b"%PDF-1.4")
        reserved: set[str] = set()
        barrier = threading.Barrier(6)

        def reserve() -> Path:
            barrier.wait()
            return reserve_output_path(source, reserved=reserved)

        with ThreadPoolExecutor(max_workers=6) as pool:
            paths = list(pool.map(lambda _: reserve(), range(6)))

        assert len(set(paths)) == 6
        assert all(p.exists() for p in paths)
        assert tmp_path / "doc_signed.pdf" in paths
        assert tmp_path / "doc_signed (6).pdf" in paths

        for path in paths:
            release_output_path(path)
        assert all(not p.exists() for p in paths)

    def test_readonly_parent_directory_raises(self, tmp_path: Path):
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            pytest.skip("root bypasses directory permissions")
        source_dir = tmp_path / "readonly"
        source_dir.mkdir()
        source = source_dir / "doc.pdf"
        source.write_bytes(b"%PDF-1.4")
        source_dir.chmod(0o500)
        try:
            with pytest.raises(OSError):
                reserve_output_path(source)
        finally:
            source_dir.chmod(0o700)

    def test_reserved_raw_path_blocks_reservation(self, tmp_path: Path):
        source = tmp_path / "doc.pdf"
        source.write_bytes(b"%PDF-1.4")
        reserved = {str(tmp_path / "doc_signed.pdf")}

        output = reserve_output_path(source, reserved=reserved)

        assert output == tmp_path / "doc_signed (2).pdf"
        release_output_path(output)


class TestOutputDirectory:
    def test_resolve_creates_output_dir_and_places_unique_output(self, tmp_path: Path):
        source_dir = tmp_path / "source"
        source_dir.mkdir()
        source = source_dir / "document.pdf"
        source.write_bytes(b"%PDF-1.4 original")
        output_dir = tmp_path / "out" / "nested"

        first = resolve_output_path(source, output_dir=output_dir)

        assert output_dir.is_dir()
        assert first == output_dir / "document_signed.pdf"
        assert source.read_bytes() == b"%PDF-1.4 original"

    def test_resolve_output_dir_collision_and_reserved(self, tmp_path: Path):
        source = tmp_path / "document.pdf"
        source.write_bytes(b"%PDF-1.4")
        output_dir = tmp_path / "out"
        output_dir.mkdir()
        existing = output_dir / "document_signed.pdf"
        existing.write_bytes(b"existing")
        reserved = {str(output_dir / "document_signed (2).pdf")}

        resolved = resolve_output_path(source, output_dir=output_dir, reserved=reserved)

        assert resolved == output_dir / "document_signed (3).pdf"
        assert existing.read_bytes() == b"existing"

    def test_resolve_output_dir_never_returns_input_path(self, tmp_path: Path):
        source = tmp_path / "document.pdf"
        source.write_bytes(b"%PDF-1.4 original")

        resolved = resolve_output_path(source, overwrite=True, output_dir=tmp_path)

        assert resolved == tmp_path / "document_signed.pdf"
        assert resolved != source
        assert source.read_bytes() == b"%PDF-1.4 original"

    def test_resolve_rejects_file_as_output_dir_and_empty_string(self, tmp_path: Path):
        source = tmp_path / "document.pdf"
        source.write_bytes(b"%PDF-1.4")
        not_dir = tmp_path / "not-a-dir"
        not_dir.write_text("file")

        with pytest.raises(ValueError, match="not a directory"):
            resolve_output_path(source, output_dir=not_dir)
        with pytest.raises(ValueError, match="empty"):
            resolve_output_path(source, output_dir="   ")

    def test_reserve_output_dir_creates_dir_and_unique_files(self, tmp_path: Path):
        source = tmp_path / "document.pdf"
        source.write_bytes(b"%PDF-1.4 original")
        output_dir = tmp_path / "out" / "nested"
        reserved: set[str] = set()

        first = reserve_output_path(source, output_dir=output_dir, reserved=reserved)
        second = reserve_output_path(source, output_dir=output_dir, reserved=reserved)

        try:
            assert first == output_dir / "document_signed.pdf"
            assert second == output_dir / "document_signed (2).pdf"
            assert first.exists() and first.stat().st_size == 0
            assert second.exists() and second.stat().st_size == 0
            assert source.read_bytes() == b"%PDF-1.4 original"
            assert not (tmp_path / "document_signed.pdf").exists()
        finally:
            release_output_path(first)
            release_output_path(second)
        assert not first.exists()
        assert not second.exists()
        assert not reserved

    def test_reserve_output_dir_rejects_file_path(self, tmp_path: Path):
        source = tmp_path / "document.pdf"
        source.write_bytes(b"%PDF-1.4")
        not_dir = tmp_path / "file"
        not_dir.write_text("x")

        with pytest.raises(ValueError, match="not a directory"):
            reserve_output_path(source, output_dir=not_dir)


class TestCommitOutput:
    def test_commit_replaces_final_and_removes_temp(self, tmp_path: Path):
        source = tmp_path / "doc.pdf"
        source.write_bytes(b"%PDF-1.4")
        output = reserve_output_path(source)
        temp = tmp_path / ".doc_signed.pdf.tmp.test"
        temp.write_bytes(b"new signed content")

        commit_output(temp, output)

        assert not temp.exists()
        assert output.read_bytes() == b"new signed content"
        # Released ownership: later release must not delete committed output.
        release_output_path(output)
        assert output.read_bytes() == b"new signed content"

    def test_commit_missing_temp_raises_and_keeps_final(self, tmp_path: Path):
        final = tmp_path / "final.pdf"
        final.write_bytes(b"existing")

        with pytest.raises(FileNotFoundError):
            commit_output(tmp_path / "missing.tmp", final)

        assert final.read_bytes() == b"existing"

    def test_commit_replaces_symlink_without_touching_target(self, tmp_path: Path):
        target = tmp_path / "target.pdf"
        target.write_bytes(b"target")
        link = tmp_path / "doc_signed.pdf"
        link.symlink_to(target)
        temp = tmp_path / ".doc_signed.pdf.tmp.test"
        temp.write_bytes(b"new")

        commit_output(temp, link)

        assert not link.is_symlink()
        assert link.read_bytes() == b"new"
        assert target.read_bytes() == b"target"

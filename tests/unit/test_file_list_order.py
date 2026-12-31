"""Tests for deterministic insertion ordering in FileListWidget."""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import tests.unit.conftest_gui  # noqa: F401  # Install GTK mocks before GUI imports


class FakeRow:
    """Lightweight stand-in for FileRow, avoiding GTK and PDFValidator work."""

    def __init__(self, file_path: Path, listbox: "FakeListBox") -> None:
        self.file_path = file_path
        self._listbox = listbox

    def get_next_sibling(self):
        try:
            index = self._listbox.rows.index(self)
        except ValueError:
            return None
        if index + 1 < len(self._listbox.rows):
            return self._listbox.rows[index + 1]
        return None


class FakeListBox:
    """Minimal Gtk.ListBox stand-in for row ordering tests."""

    def __init__(self) -> None:
        self.rows: list[FakeRow] = []
        self.placeholder = None

    def append(self, row: FakeRow) -> None:
        self.rows.append(row)

    def remove(self, row: FakeRow) -> None:
        self.rows.remove(row)

    def get_first_child(self):
        return self.rows[0] if self.rows else None

    def set_placeholder(self, placeholder) -> None:
        self.placeholder = placeholder


def _make_widget():
    """Construct a real FileListWidget instance without needing real GTK."""
    from pdfsigner.gui.file_list_widget import FileListWidget

    base = FileListWidget.__bases__[0]
    widget = object.__new__(FileListWidget)
    with (
        patch.object(base, "set_policy", create=True),
        patch.object(base, "set_child", create=True),
        patch.object(FileListWidget, "_create_placeholder", return_value=MagicMock()),
    ):
        FileListWidget.__init__(widget)
    widget.listbox = FakeListBox()
    widget._create_placeholder = MagicMock(return_value=MagicMock())
    return widget


def test_file_list_preserves_insertion_order_and_deduplicates(tmp_path: Path) -> None:
    widget = _make_widget()
    paths = [tmp_path / f"doc_{index}.pdf" for index in range(12)]

    with patch(
        "pdfsigner.gui.file_list_widget.FileRow",
        side_effect=lambda path: FakeRow(path, widget.listbox),
    ):
        for path in paths:
            assert widget.add_file(path) is True

        # Duplicate add is rejected and does not alter order or row count.
        assert widget.add_file(paths[4]) is False

        assert widget.get_files() == paths
        assert widget.get_file_count() == len(paths)
        assert [row.file_path for row in widget.listbox.rows] == paths

        # Removing from the middle keeps the remaining insertion order.
        widget.remove_file(paths[4])
        expected_after_remove = [path for path in paths if path != paths[4]]
        assert widget.get_files() == expected_after_remove
        assert widget.get_file_count() == len(expected_after_remove)
        assert [row.file_path for row in widget.listbox.rows] == expected_after_remove

        # Removing a missing path is a no-op.
        widget.remove_file(tmp_path / "not-present.pdf")
        assert widget.get_files() == expected_after_remove

        widget.clear()
        assert widget.get_files() == []
        assert widget.get_file_count() == 0
        assert widget.listbox.rows == []


def test_file_paths_storage_is_insertion_ordered_mapping() -> None:
    widget = _make_widget()

    assert isinstance(widget._file_paths, dict)
    assert list(widget._file_paths.keys()) == []


def test_file_row_remove_button_removes_from_ordered_mapping(tmp_path: Path) -> None:
    from pdfsigner.gui.file_list_widget import FileRow

    widget = _make_widget()
    path = tmp_path / "removable.pdf"
    other = tmp_path / "other.pdf"
    widget._file_paths = {path: None, other: None}

    removed: list[object] = []
    frame = SimpleNamespace(get_parent=lambda: widget)
    listbox_node = SimpleNamespace(get_parent=lambda: frame, remove=removed.append)
    row_container = SimpleNamespace(get_parent=lambda: listbox_node)

    row = object.__new__(FileRow)
    row.file_path = path
    row.get_parent = lambda: row_container

    row._on_remove_clicked(MagicMock())

    assert path not in widget._file_paths
    assert list(widget._file_paths) == [other]
    assert removed == [row_container]

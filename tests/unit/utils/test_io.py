"""Tests for the I/O utilities module."""

import os
from pathlib import Path
from unittest.mock import patch

import pytest

from mcp_atlassian.utils.io import is_read_only_mode, validate_safe_path


def test_is_read_only_mode_default():
    """Test that is_read_only_mode returns False by default."""
    # Arrange - Make sure READ_ONLY_MODE is not set
    with patch.dict(os.environ, clear=True):
        # Act
        result = is_read_only_mode()

        # Assert
        assert result is False


def test_is_read_only_mode_true():
    """Test that is_read_only_mode returns True when environment variable is set to true."""
    # Arrange - Set READ_ONLY_MODE to true
    with patch.dict(os.environ, {"READ_ONLY_MODE": "true"}):
        # Act
        result = is_read_only_mode()

        # Assert
        assert result is True


def test_is_read_only_mode_yes():
    """Test that is_read_only_mode returns True when environment variable is set to yes."""
    # Arrange - Set READ_ONLY_MODE to yes
    with patch.dict(os.environ, {"READ_ONLY_MODE": "yes"}):
        # Act
        result = is_read_only_mode()

        # Assert
        assert result is True


def test_is_read_only_mode_one():
    """Test that is_read_only_mode returns True when environment variable is set to 1."""
    # Arrange - Set READ_ONLY_MODE to 1
    with patch.dict(os.environ, {"READ_ONLY_MODE": "1"}):
        # Act
        result = is_read_only_mode()

        # Assert
        assert result is True


def test_is_read_only_mode_on():
    """Test that is_read_only_mode returns True when environment variable is set to on."""
    # Arrange - Set READ_ONLY_MODE to on
    with patch.dict(os.environ, {"READ_ONLY_MODE": "on"}):
        # Act
        result = is_read_only_mode()

        # Assert
        assert result is True


def test_is_read_only_mode_uppercase():
    """Test that is_read_only_mode is case-insensitive."""
    # Arrange - Set READ_ONLY_MODE to TRUE (uppercase)
    with patch.dict(os.environ, {"READ_ONLY_MODE": "TRUE"}):
        # Act
        result = is_read_only_mode()

        # Assert
        assert result is True


def test_is_read_only_mode_false():
    """Test that is_read_only_mode returns False when environment variable is set to false."""
    # Arrange - Set READ_ONLY_MODE to false
    with patch.dict(os.environ, {"READ_ONLY_MODE": "false"}):
        # Act
        result = is_read_only_mode()

        # Assert
        assert result is False


# --- validate_safe_path tests ---


class TestValidateSafePath:
    """Tests for validate_safe_path."""

    def test_safe_relative_path(self, tmp_path: Path) -> None:
        """Relative path within base_dir is accepted."""
        result = validate_safe_path("subdir/file.txt", base_dir=tmp_path)
        assert result == (tmp_path / "subdir" / "file.txt").resolve()

    def test_safe_absolute_path_within_base(self, tmp_path: Path) -> None:
        """Absolute path inside base_dir is accepted."""
        target = tmp_path / "sub" / "file.txt"
        result = validate_safe_path(str(target), base_dir=tmp_path)
        assert result == target.resolve()

    def test_traversal_dotdot(self, tmp_path: Path) -> None:
        """Relative path with ../ escaping base_dir raises ValueError."""
        with pytest.raises(ValueError, match="Path traversal detected"):
            validate_safe_path("../../etc/passwd", base_dir=tmp_path)

    def test_traversal_absolute_outside(self, tmp_path: Path) -> None:
        """Absolute path outside base_dir raises ValueError."""
        with pytest.raises(ValueError, match="Path traversal detected"):
            validate_safe_path("/etc/passwd", base_dir=tmp_path)

    def test_traversal_nested(self, tmp_path: Path) -> None:
        """Nested traversal normalised by resolve() raises ValueError."""
        with pytest.raises(ValueError, match="Path traversal detected"):
            validate_safe_path("ok/../../../etc/shadow", base_dir=tmp_path)

    def test_defaults_to_cwd(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """When base_dir is None, defaults to os.getcwd()."""
        monkeypatch.chdir(tmp_path)
        result = validate_safe_path("child.txt")
        assert result == (tmp_path / "child.txt").resolve()


class TestValidateSafePathAllowedDirs:
    """Tests for ATTACHMENT_ALLOWED_DIRS support in validate_safe_path."""

    def test_allowed_dir_accepts_outside_path(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """Absolute path inside an allowed dir is accepted even outside base_dir."""
        base = tmp_path / "base"
        allowed = tmp_path / "downloads"
        monkeypatch.setenv("ATTACHMENT_ALLOWED_DIRS", str(allowed))
        target = allowed / "report.pdf"
        result = validate_safe_path(str(target), base_dir=base)
        assert result == target.resolve()

    def test_allowed_dir_still_blocks_other_paths(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """Paths outside both base_dir and allowed dirs are still rejected."""
        monkeypatch.setenv("ATTACHMENT_ALLOWED_DIRS", str(tmp_path / "downloads"))
        with pytest.raises(ValueError, match="Path traversal detected"):
            validate_safe_path("/etc/passwd", base_dir=tmp_path / "base")

    def test_allowed_dir_blocks_traversal_out_of_allowed(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """../ escaping an allowed dir is rejected."""
        allowed = tmp_path / "downloads"
        monkeypatch.setenv("ATTACHMENT_ALLOWED_DIRS", str(allowed))
        with pytest.raises(ValueError, match="Path traversal detected"):
            validate_safe_path(
                str(allowed / ".." / "secret.txt"), base_dir=tmp_path / "base"
            )

    def test_multiple_allowed_dirs_pathsep(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """Several dirs separated by os.pathsep are all honoured; blanks ignored."""
        a = tmp_path / "a"
        b = tmp_path / "b"
        monkeypatch.setenv(
            "ATTACHMENT_ALLOWED_DIRS", os.pathsep.join([str(a), "", f" {b} "])
        )
        assert (
            validate_safe_path(str(a / "x"), base_dir=tmp_path / "base")
            == (a / "x").resolve()
        )
        assert (
            validate_safe_path(str(b / "y"), base_dir=tmp_path / "base")
            == (b / "y").resolve()
        )

    def test_relative_path_not_resolved_against_allowed_dir(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """Relative paths stay anchored to base_dir, never to an allowed dir."""
        base = tmp_path / "base"
        monkeypatch.setenv("ATTACHMENT_ALLOWED_DIRS", str(tmp_path / "downloads"))
        assert validate_safe_path("f.txt", base_dir=base) == (base / "f.txt").resolve()

    def test_unset_env_behaves_as_before(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """Without the env var, only base_dir is permitted."""
        monkeypatch.delenv("ATTACHMENT_ALLOWED_DIRS", raising=False)
        with pytest.raises(ValueError, match="Path traversal detected"):
            validate_safe_path(str(tmp_path / "other" / "f"), base_dir=tmp_path / "b")

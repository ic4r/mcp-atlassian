"""I/O utility functions for MCP Atlassian."""

import os
from pathlib import Path

from mcp_atlassian.utils.env import is_env_extended_truthy


def is_read_only_mode() -> bool:
    """Check if the server is running in read-only mode.

    Read-only mode prevents all write operations (create, update, delete)
    while allowing all read operations. This is useful for working with
    production Atlassian instances where you want to prevent accidental
    modifications.

    Returns:
        True if read-only mode is enabled, False otherwise
    """
    return is_env_extended_truthy("READ_ONLY_MODE", "false")


ATTACHMENT_ALLOWED_DIRS_ENV = "ATTACHMENT_ALLOWED_DIRS"


def get_attachment_allowed_dirs() -> list[Path]:
    """Return extra directories that attachment file paths may live in.

    Read from the ``ATTACHMENT_ALLOWED_DIRS`` environment variable as an
    ``os.pathsep``-separated list (``:`` on POSIX, ``;`` on Windows). This lets
    a containerized server accept host paths that are bind-mounted at the same
    location inside the container (e.g. ``/Users/me/Downloads``) without
    opening the whole filesystem. Empty entries are ignored and each entry is
    resolved (symlinks followed) so comparisons match ``validate_safe_path``.

    Returns:
        Resolved allowed directories, possibly empty.
    """
    raw = os.getenv(ATTACHMENT_ALLOWED_DIRS_ENV, "")
    dirs: list[Path] = []
    for entry in raw.split(os.pathsep):
        entry = entry.strip()
        if entry:
            dirs.append(Path(entry).expanduser().resolve(strict=False))
    return dirs


def validate_safe_path(
    path: str | os.PathLike[str],
    base_dir: str | os.PathLike[str] | None = None,
) -> Path:
    """Validate that a path does not escape the base directory.

    Resolves symlinks and normalizes the path to prevent path traversal
    attacks (e.g., ``../../etc/passwd``).

    In addition to *base_dir*, absolute paths inside any directory listed in
    the ``ATTACHMENT_ALLOWED_DIRS`` environment variable are accepted (see
    :func:`get_attachment_allowed_dirs`). Relative paths are always resolved
    against *base_dir*.

    Args:
        path: The path to validate.
        base_dir: The directory the path must stay within.
            Defaults to the current working directory.

    Returns:
        The resolved, validated path.

    Raises:
        ValueError: If the resolved path escapes *base_dir* and every
            allowed directory.
    """
    if base_dir is None:
        base_dir = os.getcwd()

    resolved_base = Path(base_dir).resolve(strict=False)
    p = Path(path)
    # Resolve relative paths against base_dir, not cwd
    if not p.is_absolute():
        p = resolved_base / p
    resolved_path = p.resolve(strict=False)

    if resolved_path.is_relative_to(resolved_base):
        return resolved_path

    allowed_dirs = get_attachment_allowed_dirs()
    for allowed in allowed_dirs:
        if resolved_path.is_relative_to(allowed):
            return resolved_path

    permitted = ", ".join(str(d) for d in [resolved_base, *allowed_dirs])
    raise ValueError(
        f"Path traversal detected: {path} resolves outside {resolved_base}. "
        f"Permitted directories: {permitted}. "
        f"Set {ATTACHMENT_ALLOWED_DIRS_ENV} to allow additional directories."
    )

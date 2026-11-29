"""
Filesystem permission helpers.

Session (and config) files may contain sensitive data such as
plain-text credentials, so they must never be readable by other
users on the system. All helpers in this module are POSIX-specific:
on Windows the permission model is different (ACLs) and the Unix
permission bits are mostly meaningless, so every function degrades
to a no-op there instead of raising.
"""
import os
import tempfile
from contextlib import suppress
from pathlib import Path
from typing import Iterator, Tuple

from .compat import is_windows


# rw------- / rwx------
PRIVATE_FILE_MODE = 0o600
PRIVATE_DIR_MODE = 0o700

# Any bit set for group/other means the path is accessible beyond
# the owning user.
OTHER_ACCESS_MASK = 0o077


def is_private_mode(mode: int) -> bool:
    """Return True if the mode grants no access to group/other users."""
    return not (mode & OTHER_ACCESS_MASK)


def is_path_private(path: Path) -> bool:
    """Return True if the existing path is private to its owner."""
    return is_private_mode(path.stat().st_mode)


def tighten_file(path: Path) -> None:
    """Restrict an existing file to owner-only read/write."""
    if not is_windows:
        os.chmod(path, PRIVATE_FILE_MODE)


def tighten_directory(path: Path) -> None:
    """Restrict an existing directory to owner-only access."""
    if not is_windows:
        os.chmod(path, PRIVATE_DIR_MODE)


def ensure_private_directory(path: Path) -> None:
    """
    Make sure the given directory exists and is private (0700).

    Already existing directories — including any ancestor created on
    the way — get their permissions tightened as well, since older
    HTTPie versions left them group/world accessible.
    """
    if is_windows:
        path.mkdir(parents=True, exist_ok=True)
        return

    # Collect the ancestors that don't exist yet. mkdir(parents=True)
    # would apply the given mode only to the leaf and let the umask
    # decide the mode of the intermediate directories, so we create
    # every missing level ourselves and chmod it explicitly.
    missing = []
    current = path
    while not current.exists():
        missing.append(current)
        if current.parent == current:
            break
        current = current.parent

    for directory in reversed(missing):
        directory.mkdir()
        os.chmod(directory, PRIVATE_DIR_MODE)

    if path.exists() and not is_path_private(path):
        tighten_directory(path)


def ensure_private_path_chain(root: Path, leaf: Path) -> None:
    """
    Ensure ``leaf`` exists and is private, and tighten every already
    existing directory from ``root`` down to it. Named sessions use
    this so that a pre-existing, group/world-accessible ``sessions/``
    tree is locked down when a session is saved.
    """
    ensure_private_directory(leaf)
    if is_windows:
        return

    chain = []
    current = leaf.parent
    while current != root:
        chain.append(current)
        if current.parent == current:
            break
        current = current.parent

    for directory in reversed(chain):
        if directory.exists() and not is_path_private(directory):
            tighten_directory(directory)


def iter_config_paths(config_dir: Path) -> Iterator[Tuple[Path, bool]]:
    """
    Walk ``config_dir`` and yield ``(path, is_directory)`` pairs for
    every path whose permissions should be owner-only.
    """
    for root, dirnames, filenames in os.walk(config_dir):
        root_path = Path(root)
        for dirname in dirnames:
            yield root_path / dirname, True
        for filename in filenames:
            yield root_path / filename, False


def find_open_paths(config_dir: Path) -> Iterator[Path]:
    """Yield every file/directory under ``config_dir`` accessible by
    users other than the owner. Broken symlinks (whose target cannot
    be stat'ed) are skipped since they cannot expose any data."""
    if is_windows:
        return
    for path, _is_directory in iter_config_paths(config_dir):
        try:
            if not is_path_private(path):
                yield path
        except OSError:
            continue


def write_private_file(path: Path, content: str, encoding: str, *,
                       mode: int = PRIVATE_FILE_MODE) -> None:
    """
    Atomically write ``content`` to ``path`` with owner-only
    permissions.

    The temporary file is created through :func:`tempfile.mkstemp`,
    which always uses 0600 — so the data is never group/world
    readable, not even for an instant — and :func:`os.replace` makes
    the publication atomic.
    """
    fd, tmp_name = tempfile.mkstemp(
        prefix=path.name + '.',
        suffix='.tmp',
        dir=str(path.parent),
    )
    try:
        if not is_windows:
            # mkstemp() already gives 0600; this also lets callers
            # preserve a pre-existing mode (e.g. anonymous sessions).
            os.fchmod(fd, mode)
        with os.fdopen(fd, 'w', encoding=encoding, newline='') as f:
            f.write(content)
        os.replace(tmp_name, path)
    except BaseException:
        with suppress(OSError):
            os.unlink(tmp_name)
        raise

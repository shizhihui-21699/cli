"""
Tests for the owner-only permissions of session/config files and the
`httpie cli sessions check-permissions` command.

Session files may contain plain-text credentials, so they must never
be readable by other users — neither during writing nor afterwards.
"""
import glob
import os
import stat
from unittest import mock

import pytest

from httpie import compat, config, permissions
from httpie.compat import is_windows
from httpie.manager.tasks import sessions as sessions_task
from httpie.permissions import (
    PRIVATE_DIR_MODE,
    PRIVATE_FILE_MODE,
    ensure_private_directory,
    find_open_paths,
    is_path_private,
    write_private_file,
)
from httpie.sessions import SESSIONS_DIR_NAME, Session, get_httpie_session
from httpie.status import ExitStatus

from .utils import MockEnvironment, httpie


pytestmark = pytest.mark.skipif(is_windows, reason='Unix permission bits only')


def mode_of(path) -> int:
    return path.stat().st_mode & 0o777


@pytest.fixture
def env():
    environment = MockEnvironment()
    # Force the lazy creation of an isolated temp config directory.
    assert environment.config is not None
    yield environment
    environment.cleanup()


class TestPrivateFileWriting:

    def test_new_file_is_private(self, tmp_path):
        target = tmp_path / 'session.json'
        write_private_file(target, '{}', 'utf-8')
        assert mode_of(target) == PRIVATE_FILE_MODE

    def test_temp_file_is_private_while_writing(self, tmp_path):
        target = tmp_path / 'session.json'
        observed_modes = []
        real_fdopen = os.fdopen

        def spying_fdopen(fd, *args, **kwargs):
            observed_modes.append(os.fstat(fd).st_mode & 0o777)
            return real_fdopen(fd, *args, **kwargs)

        with mock.patch.object(os, 'fdopen', spying_fdopen):
            write_private_file(target, '{}', 'utf-8')

        assert observed_modes
        assert all(mode == PRIVATE_FILE_MODE for mode in observed_modes)

    def test_overwrite_replaces_existing_file_atomically(self, tmp_path):
        target = tmp_path / 'session.json'
        target.write_text('old')
        os.chmod(target, 0o644)

        write_private_file(target, 'new', 'utf-8')

        assert target.read_text() == 'new'
        assert mode_of(target) == PRIVATE_FILE_MODE
        assert not glob.glob(str(tmp_path / '*.tmp'))

    def test_failed_write_leaves_original_untouched(self, tmp_path):
        target = tmp_path / 'session.json'
        target.write_text('original')

        with pytest.raises(RuntimeError):
            with mock.patch.object(
                os, 'replace', side_effect=RuntimeError('disk on fire')
            ):
                write_private_file(target, 'new', 'utf-8')

        assert target.read_text() == 'original'
        assert not glob.glob(str(tmp_path / '*.tmp'))

    def test_existing_mode_can_be_preserved(self, tmp_path):
        target = tmp_path / 'session.json'
        target.write_text('{}')
        os.chmod(target, 0o640)

        write_private_file(target, '{}', 'utf-8', mode=mode_of(target))

        assert mode_of(target) == 0o640


class TestPrivateDirectories:

    def test_new_directory_tree_is_private(self, tmp_path):
        target = tmp_path / 'sessions' / 'pie.dev'
        ensure_private_directory(target)

        assert mode_of(target) == PRIVATE_DIR_MODE
        assert mode_of(target.parent) == PRIVATE_DIR_MODE

    def test_existing_wide_directory_is_tightened(self, tmp_path):
        target = tmp_path / 'sessions'
        target.mkdir()
        os.chmod(target, 0o777)

        ensure_private_directory(target)

        assert mode_of(target) == PRIVATE_DIR_MODE


class TestNamedSessionPermissions:

    def _named_session(self, env):
        return get_httpie_session(
            env,
            env.config_dir,
            'user1',
            'pie.dev',
            'http://pie.dev',
        )

    def test_new_session_file_and_dirs_are_private(self, env):
        session = self._named_session(env)
        session.save()

        assert mode_of(session.path) == PRIVATE_FILE_MODE
        assert mode_of(session.path.parent) == PRIVATE_DIR_MODE
        assert mode_of(env.config_dir / SESSIONS_DIR_NAME) == PRIVATE_DIR_MODE
        assert not glob.glob(str(session.path.parent / '*.tmp'))

    def test_config_file_is_private(self, env):
        env.config.save()
        config_path = env.config_dir / 'config.json'
        assert mode_of(config_path) == PRIVATE_FILE_MODE

    def test_legacy_wide_session_file_is_tightened_on_load(self, env):
        session = self._named_session(env)
        session.save()
        os.chmod(session.path, 0o666)
        assert not is_path_private(session.path)

        reloaded = self._named_session(env)

        assert reloaded.path == session.path
        assert mode_of(session.path) == PRIVATE_FILE_MODE

    def test_legacy_wide_sessions_tree_is_tightened_on_save(self, env):
        sessions_dir = env.config_dir / SESSIONS_DIR_NAME
        host_dir = sessions_dir / 'pie.dev'
        host_dir.mkdir(parents=True)
        os.chmod(sessions_dir, 0o755)
        os.chmod(host_dir, 0o777)

        session = self._named_session(env)
        session.save()

        assert mode_of(sessions_dir) == PRIVATE_DIR_MODE
        assert mode_of(host_dir) == PRIVATE_DIR_MODE

    def test_directly_constructed_session_without_id_loads(self, env):
        # Some callers (and tests) build a Session without going
        # through get_httpie_session(), leaving session_id as None.
        session_path = env.config_dir / 'bare.json'
        session_path.write_text('{}')
        session = Session(
            session_path, env=env, session_id=None, bound_host=None
        )
        session.load()  # must not raise on the None session id
        session.save()
        assert session_path.exists()


class TestAnonymousSessionPermissions:
    """Anonymous sessions are user-provided paths and must be left alone."""

    def _anonymous_session(self, env, path):
        return get_httpie_session(
            env,
            env.config_dir,
            str(path),
            'pie.dev',
            'http://pie.dev',
        )

    def test_existing_file_mode_is_preserved(self, env, tmp_path):
        path = tmp_path / 'anon.json'
        path.write_text('{}')
        os.chmod(path, 0o644)

        session = self._anonymous_session(env, path)
        assert mode_of(path) == 0o644  # load does not touch it

        session.save()
        assert mode_of(path) == 0o644  # save preserves it as well

    def test_new_anonymous_file_is_still_private(self, env, tmp_path):
        path = tmp_path / 'brand-new-anon.json'
        session = self._anonymous_session(env, path)
        session.save()

        assert mode_of(path) == PRIVATE_FILE_MODE


class TestFindOpenPaths:

    def test_finds_wide_files_and_directories(self, env):
        wide_file = env.config_dir / 'wide.json'
        wide_file.write_text('{}')
        os.chmod(wide_file, 0o644)

        wide_dir = env.config_dir / 'wide-dir'
        wide_dir.mkdir()
        os.chmod(wide_dir, 0o755)

        private_file = env.config_dir / 'private.json'
        private_file.write_text('{}')
        os.chmod(private_file, 0o600)

        found = set(find_open_paths(env.config_dir))

        assert wide_file in found
        assert wide_dir in found
        assert private_file not in found

    def test_broken_symlinks_are_skipped(self, env):
        env.config_dir.joinpath('dangling.json').symlink_to(
            env.config_dir / 'missing-target.json'
        )

        # Must not raise on the unreadable symlink.
        assert list(find_open_paths(env.config_dir)) == []

        result = httpie('cli', 'sessions', 'check-permissions', env=env)
        assert result.exit_status == ExitStatus.SUCCESS


class TestCheckPermissionsCommand:

    def test_clean_config_dir_reports_nothing(self, env):
        result = httpie('cli', 'sessions', 'check-permissions', env=env)

        assert result.exit_status == ExitStatus.SUCCESS
        assert 'private' in result

    def _make_wide_tree(self, env):
        host_dir = env.config_dir / SESSIONS_DIR_NAME / 'pie.dev'
        host_dir.mkdir(parents=True)
        os.chmod(host_dir, 0o755)
        session_file = host_dir / 'user1.json'
        session_file.write_text('{}')
        os.chmod(session_file, 0o644)
        return host_dir, session_file

    def test_reports_open_paths_without_fixing(self, env):
        host_dir, session_file = self._make_wide_tree(env)

        result = httpie('cli', 'sessions', 'check-permissions', env=env)

        assert result.exit_status == ExitStatus.ERROR
        assert str(session_file) in result
        assert stat.filemode(session_file.stat().st_mode) in result
        assert '--fix' in result
        # Nothing was changed.
        assert mode_of(session_file) == 0o644
        assert mode_of(host_dir) == 0o755

    def test_fix_tightens_everything(self, env):
        host_dir, session_file = self._make_wide_tree(env)

        result = httpie(
            'cli', 'sessions', 'check-permissions', '--fix', env=env
        )

        assert result.exit_status == ExitStatus.SUCCESS
        assert mode_of(session_file) == PRIVATE_FILE_MODE
        assert mode_of(host_dir) == PRIVATE_DIR_MODE

        follow_up = httpie('cli', 'sessions', 'check-permissions', env=env)
        assert follow_up.exit_status == ExitStatus.SUCCESS


class TestWindowsDegradation:

    def test_all_permission_helpers_are_noop_on_windows(self, tmp_path):
        path = tmp_path / 'session.json'
        path.write_text('{}')

        with mock.patch.object(permissions, 'is_windows', True), \
                mock.patch.object(os, 'chmod') as chmod_spy, \
                mock.patch.object(os, 'fchmod') as fchmod_spy:
            write_private_file(path, '{}', 'utf-8')
            ensure_private_directory(tmp_path / 'new' / 'dir')
            assert list(find_open_paths(tmp_path)) == []

        assert path.exists()
        assert (tmp_path / 'new' / 'dir').is_dir()
        # On Windows none of the Unix permission syscalls are used.
        chmod_spy.assert_not_called()
        fchmod_spy.assert_not_called()

    def test_check_command_is_a_noop_on_windows(self):
        env = MockEnvironment()
        with mock.patch.object(compat, 'is_windows', True), \
                mock.patch.object(permissions, 'is_windows', True), \
                mock.patch.object(config, 'is_windows', True), \
                mock.patch.object(sessions_task, 'is_windows', True):
            result = httpie(
                'cli', 'sessions', 'check-permissions', env=env
            )
        try:
            assert result.exit_status == ExitStatus.SUCCESS
            assert 'Unix-like systems' in result
        finally:
            env.cleanup()

    def test_session_lifecycle_works_on_windows(self, tmp_path):
        env = MockEnvironment()
        try:
            with mock.patch.object(compat, 'is_windows', True), \
                    mock.patch.object(permissions, 'is_windows', True), \
                    mock.patch.object(config, 'is_windows', True):
                session = get_httpie_session(
                    env,
                    env.config_dir,
                    'user1',
                    'pie.dev',
                    'http://pie.dev',
                )
                session.save()
                assert session.path.exists()

                reloaded = get_httpie_session(
                    env,
                    env.config_dir,
                    'user1',
                    'pie.dev',
                    'http://pie.dev',
                )
                reloaded.save()
        finally:
            env.cleanup()

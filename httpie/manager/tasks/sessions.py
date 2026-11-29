import argparse
import stat

from httpie.compat import is_windows
from httpie.sessions import SESSIONS_DIR_NAME, get_httpie_session
from httpie.status import ExitStatus
from httpie.context import Environment
from httpie.legacy import v3_1_0_session_cookie_format, v3_2_0_session_header_format
from httpie.manager.cli import missing_subcommand, parser
from httpie.permissions import (
    PRIVATE_DIR_MODE,
    PRIVATE_FILE_MODE,
    find_open_paths,
    tighten_directory,
    tighten_file,
)
from httpie.utils import is_version_greater


FIXERS_TO_VERSIONS = {
    '3.1.0': v3_1_0_session_cookie_format.fix_layout,
    '3.2.0': v3_2_0_session_header_format.fix_layout,
}


def cli_sessions(env: Environment, args: argparse.Namespace) -> ExitStatus:
    action = args.cli_sessions_action
    if action is None:
        parser.error(missing_subcommand('cli', 'sessions'))

    if action == 'upgrade':
        return cli_upgrade_session(env, args)
    elif action == 'upgrade-all':
        return cli_upgrade_all_sessions(env, args)
    elif action == 'check-permissions':
        return cli_check_permissions(env, args)
    else:
        raise ValueError(f'Unexpected action: {action}')


def upgrade_session(env: Environment, args: argparse.Namespace, hostname: str, session_name: str):
    session = get_httpie_session(
        env=env,
        config_dir=env.config.directory,
        session_name=session_name,
        host=hostname,
        url=hostname,
        suppress_legacy_warnings=True
    )

    session_name = session.path.stem
    if session.is_new():
        env.log_error(f'{session_name!r} @ {hostname!r} does not exist.')
        return ExitStatus.ERROR

    fixers = [
        fixer
        for version, fixer in FIXERS_TO_VERSIONS.items()
        if is_version_greater(version, session.version)
    ]

    if len(fixers) == 0:
        env.stdout.write(f'{session_name!r} @ {hostname!r} is already up to date.\n')
        return ExitStatus.SUCCESS

    for fixer in fixers:
        fixer(session, hostname, args)

    session.save(bump_version=True)
    env.stdout.write(f'Upgraded {session_name!r} @ {hostname!r} to v{session.version}\n')
    return ExitStatus.SUCCESS


def cli_upgrade_session(env: Environment, args: argparse.Namespace) -> ExitStatus:
    return upgrade_session(
        env,
        args=args,
        hostname=args.hostname,
        session_name=args.session
    )


def cli_upgrade_all_sessions(env: Environment, args: argparse.Namespace) -> ExitStatus:
    session_dir_path = env.config_dir / SESSIONS_DIR_NAME

    status = ExitStatus.SUCCESS
    for host_path in session_dir_path.iterdir():
        hostname = host_path.name
        for session_path in host_path.glob("*.json"):
            session_name = session_path.stem
            status |= upgrade_session(
                env,
                args=args,
                hostname=hostname,
                session_name=session_name
            )
    return status


def cli_check_permissions(env: Environment, args: argparse.Namespace) -> ExitStatus:
    """
    Report (and optionally fix) files/directories inside the config
    directory that are accessible by users other than the owner.
    """
    if is_windows:
        # Unix permission bits don't apply on Windows, where access
        # control is handled through ACLs. There is nothing to check
        # or fix here.
        env.stdout.write(
            'Permission checks are only supported on Unix-like systems; '
            'on Windows, access to the config directory is controlled by '
            'the filesystem ACLs.\n'
        )
        return ExitStatus.SUCCESS

    open_paths = sorted(
        find_open_paths(env.config_dir),
        key=lambda path: str(path),
    )

    if not open_paths:
        env.stdout.write(
            f'All files inside {env.config_dir} are private to your '
            f'user account.\n'
        )
        return ExitStatus.SUCCESS

    for path in open_paths:
        env.stdout.write(
            f'{stat.filemode(path.stat().st_mode)} {path}\n'
        )

    if not args.fix:
        env.stdout.write(
            f'\nFound {len(open_paths)} path(s) accessible by other users. '
            f'Run `httpie cli sessions check-permissions --fix` to tighten '
            f'them all to owner-only access '
            f'({PRIVATE_FILE_MODE:03o} for files, {PRIVATE_DIR_MODE:03o} '
            f'for directories).\n'
        )
        # A non-zero status makes the check usable in scripts/CI.
        return ExitStatus.ERROR

    for path in open_paths:
        if path.is_dir():
            tighten_directory(path)
        else:
            tighten_file(path)

    env.stdout.write(
        f'\nTightened the permissions of {len(open_paths)} path(s); they are '
        f'now private to your user account.\n'
    )
    return ExitStatus.SUCCESS

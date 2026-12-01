"""Back up or restore a Doctrinopolis SQLite database to a new file."""

import argparse
import os
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory


def copy_database(source: Path, destination: Path, *, restore: bool = False) -> None:
    if not source.is_file():
        raise ValueError(f'Source database does not exist: {source}')
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(f'Destination already exists: {destination}')

    deadline = time.monotonic() + 120

    def check_deadline(status, _remaining, _total):
        if status != sqlite3.SQLITE_DONE and time.monotonic() >= deadline:
            raise TimeoutError('Could not finish the SQLite copy within two minutes. Try again during a quieter period.')

    # Build and validate privately, then publish without replacing any existing file.
    with TemporaryDirectory(prefix='.doctrinopolis-', dir=destination.parent) as temp_dir:
        copy = Path(temp_dir) / 'copy.sqlite3'
        copy.touch(mode=0o600)
        with closing(sqlite3.connect(copy)) as snapshot:
            with closing(sqlite3.connect(source.resolve().as_uri() + '?mode=ro', uri=True)) as live:
                live.backup(snapshot, pages=256, progress=check_deadline, sleep=0.05)

            required = {'settings', 'users', 'login_sessions', 'networks', 'hosts', 'addresses', 'ports'}
            tables = {row[0] for row in snapshot.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
            if not required <= tables:
                raise ValueError('Source is not a Doctrinopolis database.')
            if snapshot.execute('PRAGMA journal_mode = DELETE').fetchone()[0] != 'delete':
                raise sqlite3.DatabaseError('Could not finalize the copy as a standalone database file.')
            if restore:
                with snapshot:
                    snapshot.execute('DELETE FROM login_sessions')
            if snapshot.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
                raise sqlite3.DatabaseError('The copied database failed its SQLite integrity check.')
            if snapshot.execute('PRAGMA foreign_key_check').fetchone():
                raise sqlite3.DatabaseError('The copied database has broken record references.')
        os.link(copy, destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('backup', 'restore'))
    parser.add_argument('source', type=Path)
    parser.add_argument('destination', type=Path, help='New file in an existing directory')
    args = parser.parse_args()
    try:
        copy_database(args.source, args.destination, restore=args.operation == 'restore')
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f'{args.operation} failed: {error}\n')
    print(f'{"Backup" if args.operation == "backup" else "Restore"} saved to {args.destination}')


if __name__ == '__main__':
    main()

"""Runtime paths and migration for packaged copies of AutoScribe."""

import os
import shutil
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory


def data_directory(app_dir):
    if not getattr(sys, "frozen", False):
        return app_dir
    home = Path.home()
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or home / "AppData" / "Local")
    elif sys.platform == "darwin":
        base = home / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME") or home / ".local" / "share")
    return base / "AutoScribe"


def migrate_portable_data(app_dir, data_dir):
    """Import files left alongside an older executable without overwriting user data."""
    data_dir.mkdir(parents=True, exist_ok=True)
    if app_dir == data_dir:
        return
    files = [app_dir / name for name in ("config.json", "locations.json", "windscribe_results.db")]
    files.extend((app_dir / "reports").glob("*.csv"))
    for source in files:
        target = data_dir / source.relative_to(app_dir)
        if not source.is_file() or target.exists():
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=target.parent) as temp_dir:
            staged = Path(temp_dir) / target.name
            if source.suffix == ".db":
                with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as original:
                    with closing(sqlite3.connect(staged)) as copy:
                        original.backup(copy)
            else:
                shutil.copyfile(source, staged)
            try:
                os.link(staged, target)
            except FileExistsError:
                pass

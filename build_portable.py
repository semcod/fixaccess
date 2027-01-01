"""Rebuild the scoped launcher from local source without network access."""
from pathlib import Path
import zipfile

base = Path(__file__).resolve().parent
out = base / "bin" / "fixos"
out.parent.mkdir(exist_ok=True)
with out.open("wb") as stream:
    stream.write(b"#!/usr/bin/python3 -IS\n")
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr(zipfile.ZipInfo("__main__.py"),
                         "from fixaccess.cli import portable\nraise SystemExit(portable())\n")
        for path in sorted((base / "src/fixaccess").glob("*.py")):
            archive.writestr(zipfile.ZipInfo(f"fixaccess/{path.name}"), path.read_bytes())
out.chmod(0o755)

"""Build reproducible executable zipapp and complete source archive."""
import hashlib
from pathlib import Path
import stat
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"


def add(z, name, data, executable=False):
    info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
    info.create_system = 3
    info.external_attr = (stat.S_IFREG | (0o755 if executable else 0o644)) << 16
    z.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


def main():
    namespace = {}
    exec((ROOT / "pqcheck/__init__.py").read_text(encoding="utf-8"), namespace)
    version = namespace["__version__"]
    DIST.mkdir(exist_ok=True)
    app = DIST / "pqcheck"
    with app.open("wb") as stream:
        stream.write(b"#!/usr/bin/env python3\n")
        with zipfile.ZipFile(stream, "w") as archive:
            add(archive, "__main__.py", b"from pqcheck.cli import main\nraise SystemExit(main())\n")
            for path in sorted((ROOT / "pqcheck").glob("*.py")):
                add(archive, "pqcheck/" + path.name, path.read_bytes())
    app.chmod(0o755)
    digest = hashlib.sha256(app.read_bytes()).hexdigest()
    (DIST / "SHA256SUMS").write_bytes(f"{digest}  pqcheck\n".encode())
    bundle = DIST / f"pqcheck-{version}-source.zip"
    dirs = ("pqcheck", "scripts", "tests", "docs", "examples", ".github")
    files = [ROOT / n for n in ("AGENTS.md", "README.md", "LICENSE", "CHANGELOG.md",
                                "CONTRIBUTING.md", "SECURITY.md", ".gitignore", "pyproject.toml")]
    for folder in dirs:
        files.extend(p for p in (ROOT / folder).rglob("*") if p.is_file()
                     and "__pycache__" not in p.parts and p.suffix != ".pyc")
    with zipfile.ZipFile(bundle, "w") as archive:
        for path in sorted(files + [app, DIST / "SHA256SUMS"]):
            add(archive, f"pqcheck-{version}/" + path.relative_to(ROOT).as_posix(), path.read_bytes(), path == app)
    print(f"{bundle.name}  sha256={hashlib.sha256(bundle.read_bytes()).hexdigest()}")


if __name__ == "__main__":
    main()


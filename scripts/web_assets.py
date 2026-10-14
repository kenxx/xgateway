#!/usr/bin/env python3
"""Require and install the complete Vite build in every release artifact."""
from html.parser import HTMLParser
from pathlib import Path
import shutil
import stat
import sys
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parent.parent


class AssetReferences(HTMLParser):
    def __init__(self):
        super().__init__()
        self.references = []

    def handle_starttag(self, tag, attributes):
        attributes = dict(attributes)
        if tag == "script" and attributes.get("src"):
            self.references.append(attributes["src"])
        if tag == "link" and attributes.get("rel") in ("stylesheet", "modulepreload", "icon") and attributes.get("href"):
            self.references.append(attributes["href"])


def web_build():
    source = ROOT / "web/dist"
    if not source.is_dir() or source.is_symlink():
        raise ValueError("web/dist is missing; run pnpm --dir web build before packaging")
    for path in source.rglob("*"):
        info = path.lstat()
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            raise ValueError(f"web build must contain only regular files and directories: {path.relative_to(source)}")
    index = source / "index.html"
    if not index.is_file() or not index.stat().st_size:
        raise ValueError("web/dist/index.html is missing or empty; build the management UI before packaging")
    references = AssetReferences()
    references.feed(index.read_text())
    assets = []
    for reference in references.references:
        parsed = urlsplit(reference)
        if parsed.scheme or parsed.netloc:
            continue
        path = source / unquote(parsed.path).lstrip("/")
        if not path.resolve().is_relative_to(source.resolve()) or not path.is_file() or not path.stat().st_size:
            raise ValueError("web/dist/index.html references a missing, empty or unsafe build asset")
        assets.append(path)
    if not any(path.suffix == ".js" for path in assets) or not any(path.suffix == ".css" for path in assets):
        raise ValueError("web/dist does not contain a complete Vite JavaScript/CSS build")
    return source


def install_web_assets(destination):
    destination = Path(destination)
    shutil.copytree(web_build(), destination)
    destination.chmod(0o755)
    for path in destination.rglob("*"):
        path.chmod(0o755 if path.is_dir() else 0o644)


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Usage: web_assets.py DESTINATION")
    try:
        install_web_assets(sys.argv[1])
    except (OSError, ValueError) as error:
        raise SystemExit(f"Web UI packaging failed: {error}") from None


if __name__ == "__main__":
    main()

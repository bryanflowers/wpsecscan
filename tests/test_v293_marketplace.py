"""v2.9.3: the built-in marketplace catalogue names no drop-in.

Up to v2.9.2 `wpsecscan/data/marketplace.json` held six sample entries for
files that did not exist. Four source links pointed to a GitHub account that
is not the project's, and one of them was to be saved where the scanner loads
checks from. The entries are gone; these tests keep them gone.
"""
import json
import re
from pathlib import Path

import wpsecscan
from wpsecscan import marketplace

PACKAGE = Path(wpsecscan.__file__).resolve().parent
OWN_GITHUB = "bryanflowers/wpsecscan"


def test_builtin_catalogue_has_no_entries():
    data = json.loads(marketplace._catalogue_path().read_text(encoding="utf-8"))
    assert data["entries"] == []


def test_static_catalogue_is_reported_as_empty():
    cat = marketplace.load_catalogue(include_remote=False)
    assert cat["entries"] == []
    assert marketplace.describe_catalogue(cat) == marketplace.NO_ENTRIES_MESSAGE


def test_remote_catalogue_comes_from_the_projects_own_repository():
    assert marketplace.DEFAULT_REMOTE_URL.startswith(
        "https://raw.githubusercontent.com/" + OWN_GITHUB + "/")


def test_package_names_no_github_account_called_wpsecscan():
    """No shipped file may link to or name a repository of the GitHub
    account `wpsecscan`: the project does not own that name."""
    name = "wpsecscan"   # put together here, so that this file does not hold the links either
    pattern = re.compile(
        rf"(github\.com/(repos/)?|github\.com:|githubusercontent\.com/|ghcr\.io/|docker\.io/)"
        rf"{name}(?![\w.-])"
        rf"|{name}\.github\.io"
        rf"|@{name}/"
        rf"|(?<![\w./\\-]){name}/{name}(-[a-z0-9-]+)?(?![\w./\\])")
    hits = []
    for p in PACKAGE.rglob("*"):
        if not p.is_file() or p.suffix.lower() not in (
                ".py", ".json", ".md", ".txt", ".yml", ".yaml", ".toml", ".html", ".j2"):
            continue
        text = p.read_text(encoding="utf-8", errors="replace").lower()
        hits += [f"{p.relative_to(PACKAGE)}: {m.group(0)}" for m in pattern.finditer(text)]
    assert hits == []


def test_source_links_must_be_https():
    ok = {"source": "https://example.org/pack.json"}
    assert marketplace.safe_source_url(ok) == "https://example.org/pack.json"
    for bad in ("http://example.org/x", "file:///C:/Windows/System32/calc.exe",
                "C:\\Windows\\System32\\calc.exe", "javascript:alert(1)",
                "https://example.org/a b", "", None, 7):
        assert marketplace.safe_source_url({"source": bad}) == ""
    assert marketplace.safe_source_url({}) == ""
    assert marketplace.safe_source_url(None) == ""

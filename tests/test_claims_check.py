"""Docs-vs-code claims check (scripts/claims-check.py)."""
from __future__ import annotations

import importlib.util
import json
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _load():
    spec = importlib.util.spec_from_file_location("claims_check", ROOT / "scripts" / "claims-check.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_computed_values_are_sane():
    facts = _load().compute_facts(ROOT)
    assert facts["checks"] == 295
    assert facts["aggressive"] == 31
    # 65 at v2.8.5; the v2.9.0 `owned` subcommand makes it 66.
    assert facts["subcommands"] in (65, 66)
    assert facts["emit_formats"] == 14
    assert facts["providers"] == 16
    assert facts["helpers"] == 7
    assert facts["provers"] == 5
    assert facts["formats"] == 9
    assert facts["frameworks"] == 12


def test_forbidden_phrase_and_number_detection(tmp_path):
    mod = _load()
    (tmp_path / "README.md").write_text(
        "We ship 12 push providers.\nUse winget install x\n16 push providers ok\n",
        encoding="utf-8",
    )
    facts = {"checks": 295, "aggressive": 31, "passive": 264, "checks_non_auth": 294,
             "subcommands": 66, "emit_formats": 14, "providers": 16, "helpers": 7,
             "provers": 5, "frameworks": 12, "formats": 9, "monitors": 1, "sources": 8}
    counter = [0]
    problems = mod.check(tmp_path, facts=facts, verified=counter)
    assert len(problems) == 2
    assert any("winget install" in p for p in problems)
    assert any("12 push providers" in p for p in problems)
    assert counter[0] == 1


def test_ignore_marker_skips_number_scan_but_not_forbidden_scan(tmp_path):
    mod = _load()
    (tmp_path / "README.md").write_text(
        "We ship 12 push providers. <!-- claims-check: ignore -->\n"
        "brew install x <!-- claims-check: ignore -->\n"
        "We ship 12 push providers.\n",
        encoding="utf-8",
    )
    facts = {"checks": 295, "aggressive": 31, "passive": 264, "checks_non_auth": 294,
             "subcommands": 66, "emit_formats": 14, "providers": 16, "helpers": 7,
             "provers": 5, "frameworks": 12, "formats": 9, "monitors": 1, "sources": 8}
    problems = mod.check(tmp_path, facts=facts, verified=[0])
    assert len(problems) == 2
    assert not any(p.startswith("README.md:1:") for p in problems)
    assert any(p.startswith("README.md:2:") and "brew install" in p for p in problems)
    assert any(p.startswith("README.md:3:") for p in problems)


_FACTS = {"checks": 295, "aggressive": 31, "passive": 264, "checks_non_auth": 294,
          "subcommands": 66, "emit_formats": 14, "providers": 16, "helpers": 7,
          "provers": 5, "frameworks": 12, "formats": 9, "monitors": 1, "sources": 8}


@pytest.mark.parametrize("line", [
    "Supply-chain: SLSA level 3 provenance",
    "supply-chain: slsa l3",
    "WINGET INSTALL wpsecscan",
    "Brew Install wpsecscan",
    "see BUG-bounty.md",
])
def test_forbidden_phrases_are_matched_case_insensitively(tmp_path, line):
    (tmp_path / "README.md").write_text(line + "\n", encoding="utf-8")
    problems = _load().check(tmp_path, facts=_FACTS, verified=[0])
    assert len(problems) == 1, problems
    assert problems[0].startswith("README.md:1: forbidden phrase")


def test_dead_hosts_are_caught_in_extension_manifests_and_ci_templates(tmp_path):
    (tmp_path / "README.md").write_text("fine\n", encoding="utf-8")
    ff = tmp_path / "browser-extension" / "firefox"
    ff.mkdir(parents=True)
    (ff / "manifest.json").write_text(
        '{"gecko": {"id": "x@WPSecScan.DEV"}}\n', encoding="utf-8")
    (tmp_path / "browser-extension" / "popup.js").write_text("// wpsecscan.dev\n", encoding="utf-8")
    ci = tmp_path / "ci"
    ci.mkdir()
    (ci / "gitlab-ci.yml").write_text("script: curl https://wpsecscan.org/x\n", encoding="utf-8")
    (ci / "Jenkinsfile").write_text("// brew install ok here, not a dead host\n", encoding="utf-8")
    problems = _load().check(tmp_path, facts=_FACTS, verified=[0])
    assert sorted(p.split(":")[0] for p in problems) == [
        "browser-extension/firefox/manifest.json", "ci/gitlab-ci.yml"]


def test_repo_extension_manifests_and_ci_have_no_dead_hosts():
    mod = _load()
    for f in mod._dead_host_files(ROOT):
        assert mod._scan_dead_hosts(f, f.relative_to(ROOT).as_posix()) == []


# v2.9.0 W5: hard gate — README/FEATURES/pyproject/docs must agree with the code.
def test_repo_docs_agree_with_code():
    problems = _load().check(ROOT)
    assert not problems, "\n".join(problems)


# ---------------------------------------------------------------------------
# Claims audit of 2026-12-29: retired sentences, docs/known-limits.json and the
# generated FEATURES.md.
# ---------------------------------------------------------------------------
def test_retired_list_is_well_formed():
    mod = _load()
    seen = set()
    for line in mod.RETIRED_FILE.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        name, tab, phrase = line.partition("\t")
        assert tab and name and phrase == phrase.strip(), line
        assert len(phrase) >= 10, line
        key = " ".join(phrase.split()).casefold()
        assert key not in seen, f"double: {line}"
        seen.add(key)
    assert len(seen) > 300


def test_retired_phrase_is_found_in_any_case_and_across_a_line_break(tmp_path):
    mod = _load()
    phrase = next(p for p in mod.load_retired() if len(p.split()) >= 4 and p.isascii())
    first, rest = phrase.split(" ", 1)
    (tmp_path / "docs").mkdir()
    (tmp_path / "README.md").write_text(f"fine\nSo: {first.upper()}\n  {rest} indeed.\n", encoding="utf-8")
    (tmp_path / "docs" / "ai.md").write_text(phrase + "\n", encoding="utf-8")
    # Release notes describe past releases and stay as they are.
    (tmp_path / "docs" / "whats-new.md").write_text(phrase + "\n", encoding="utf-8")
    problems = mod.check(tmp_path, facts=_FACTS, verified=[0])
    assert [p.split(": ")[0] for p in problems if "retired phrase" in p] == ["README.md:2", "docs/ai.md:1"]


@pytest.mark.parametrize("put_back", [
    "{a} **{b}** {c}", "{a} <strong>{b}</strong> {c}", "{a}&nbsp;{b} {c}", "{a}{{' '}}{b} {c}",
    "> {a}\n> {b} {c}", "{a}\n    {b}\n    {c}",
    "{a} *{b}* {c}", "{a} [{b}](docs/x.md) {c}", '{a} {{" "}}{b} {c}', "{a}<br />{b} {c}",
])
def test_retired_phrase_is_found_with_markup_between_its_words(put_back):
    mod = _load()
    text = "one\n" + put_back.format(a="It runs", b="every check", c="on its own") + "\n"
    assert mod._retired_in(text, "x.md", ["it runs every check on its own"]) == [
        "x.md:2: retired phrase: it runs every check on its own"]
    assert mod._retired_in("It runs each check on its own.", "x.md", ["it runs every check on its own"]) == []


def test_retired_phrase_in_the_docs_config_is_found(tmp_path):
    mod = _load()
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "_config.yml").write_text(f"description: {mod.load_retired()[0]}\n", encoding="utf-8")
    problems = mod.check(tmp_path, facts=_FACTS, verified=[0])
    assert problems and all(p.startswith("docs/_config.yml:1: ") for p in problems)


def test_limits_file_names_only_things_that_exist():
    assert _load().check_limits(ROOT) == []


def _repo_with_limits(tmp_path, change):
    """A folder with the files check_limits reads, and a changed limits file."""
    mod = _load()
    data = mod.load_limits(ROOT)
    change(data)
    for name, e in mod.limit_entries(data):
        for pr in e.get("proof") or []:
            rel = pr.partition(":")[0]
            if (ROOT / rel).is_file() and not (tmp_path / rel).exists():
                (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(ROOT / rel, tmp_path / rel)
    (tmp_path / "wpsecscan").mkdir(exist_ok=True)
    shutil.copy(ROOT / "wpsecscan" / "__main__.py", tmp_path / "wpsecscan" / "__main__.py")
    (tmp_path / "docs").mkdir(exist_ok=True)
    (tmp_path / "docs" / "known-limits.json").write_text(json.dumps(data), encoding="utf-8")
    return mod


def _drop_proof(data):
    data["limits"][0]["proof"] = []


def _proof_past_the_end(data):
    data["limits"][0]["proof"] = ["wpsecscan/__main__.py:999999"]


def _proof_range_past_the_end(data):
    data["limits"][0]["proof"] = ["wpsecscan/__main__.py:10-999999"]


def _proof_range_turned_round(data):
    data["limits"][0]["proof"] = ["wpsecscan/__main__.py:50-10"]


def _retired_quote(data):
    phrase = next(p for p in _load().load_retired() if '"' in p and "`" not in p)
    data["limits"][0]["text"] = f"So: {phrase}"


def _proof_without_file(data):
    data["limits"][0]["proof"] = ["wpsecscan/no_such_file.py:1"]


@pytest.mark.parametrize("change, message", [
    (lambda d: d.update(release="0.0.1"), "release is '0.0.1'"),
    (lambda d: d.update(read_on="last week"), "read_on is not a date"),
    (lambda d: d["checks"].update(no_such_check={"text": "x", "proof": ["LICENSE"]}), "no_such_check does not exist"),
    (lambda d: d["commands"].update(nonsense={"text": "x", "proof": ["LICENSE"]}), "nonsense does not exist"),
    (lambda d: d["flags"].update({"--nonsense": {"text": "x", "proof": ["LICENSE"]}}), "--nonsense does not exist"),
    (_drop_proof, "no proof"),
    (_proof_past_the_end, "past the end"),
    (_proof_range_past_the_end, "past the end"),
    (_proof_range_turned_round, "is not a line range"),
    (_retired_quote, "retired phrase"),
    (_proof_without_file, "is not a file"),
])
def test_limits_file_faults_are_reported(tmp_path, change, message):
    mod = _repo_with_limits(tmp_path, change)
    problems = mod.check_limits(tmp_path)
    assert len(problems) == 1, problems
    assert message in problems[0]


def test_features_md_is_what_the_code_gives():
    mod = _load()
    facts = mod.compute_facts(ROOT)
    assert mod.check_features(ROOT, facts) == []
    text = mod.render_features(ROOT, facts)
    from wpsecscan.checks import ALL_CHECKS
    rows = [ln for ln in text.splitlines() if ln.startswith("| [`")]
    assert len(rows) == len(ALL_CHECKS)
    data = mod.load_limits(ROOT)
    assert sum(1 for ln in rows if not ln.endswith("|  |")) == len(data["checks"])


@pytest.mark.parametrize("name", [
    "README.md", "public/schema/share-v1.json", "src/lib/limits.js", "src/pages/sub/page.astro", "public/ai.txt",
])
def test_site_check_reads_every_file_with_claims(tmp_path, name):
    mod = _load()
    f = tmp_path / name
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(mod.load_retired()[0], encoding="utf-8")
    assert f"site {name}:1: retired phrase: {mod.load_retired()[0][:100]}" in mod.check_site(ROOT, tmp_path)


def test_site_check_reports_retired_phrases_and_an_old_limits_copy(tmp_path):
    mod = _load()
    pages = tmp_path / "src" / "pages"
    pages.mkdir(parents=True)
    (tmp_path / "src" / "data").mkdir()
    copy = tmp_path / "src" / "data" / "known-limits.json"
    shutil.copy(ROOT / "docs" / "known-limits.json", copy)
    (pages / "index.astro").write_text("<p>fine</p>\n", encoding="utf-8")
    assert mod.check_site(ROOT, tmp_path) == []
    (pages / "index.astro").write_text(f"<p>\n{mod.load_retired()[0]}\n</p>\n", encoding="utf-8")
    copy.write_text("{}", encoding="utf-8")
    problems = mod.check_site(ROOT, tmp_path)
    assert len(problems) == 2, problems
    assert "retired phrase" in problems[0] and "known-limits.json" in problems[1]


@pytest.mark.parametrize("text, wrong", [
    ("```\nwpsecscan https://example.com\n```\n", True),
    ("run `wpsecscan.exe https://example.com --json-only`\n", True),
    ('- run: wpsecscan "${{ vars.TARGET_URL }}" --json-only\n', True),
    ("wpsecscan --file sites.txt --out reports\n", True),
    ("python run.py https://example.com\n", True),
    ("wpsecscan https://example.com \\\n    --auth-user admin\n", True),
    ("wpsecscan https://example.com \\\n    --quiet\n", False),
    ("wpsecscan https://example.com -q\n", False),
    ('wpsecscan "https://example.com"\n', True),
    ("wpsecscan --json-only --out reports https://example.com\n", True),
    ("wpsecscan --out reports --file sites.txt\n", True),
    ("wpsecscan \\\n  https://example.com\n", True),
    ("wpsecscan https://example.com   # add --quiet\n", True),
    ("wpsecscan --quiet --out reports https://example.com\n", False),
    ("wpsecscan --diff old.json new.json\n", False),
    ("cosign verify-blob wpsecscan.exe \\\n  --certificate-oidc-issuer https://example.com\n", False),
    ("wpsecscan kev https://example.com\n", False),
    ("wpsecscan only cookies https://example.com\n", False),
    ("git clone https://github.com/bryanflowers/wpsecscan\nhttps://example.com\n", False),
])
def test_scan_examples_need_quiet_while_the_limit_stands(tmp_path, text, wrong):
    mod = _load()
    f = tmp_path / "README.md"
    f.write_text(text, encoding="utf-8")
    found = mod._scan_examples(f, "README.md", {"limits": [{"id": mod.CRASH_LIMIT}]})
    assert bool(found) is wrong, found
    assert mod._scan_examples(f, "README.md", {"limits": []}) == []


def test_site_check_reports_a_scan_example_without_quiet(tmp_path):
    mod = _load()
    if not any(e["id"] == mod.CRASH_LIMIT for e in mod.load_limits(ROOT)["limits"]):
        pytest.skip("the fault is repaired")
    page = tmp_path / "src" / "pages" / "index.astro"
    page.parent.mkdir(parents=True)
    page.write_text("<code>wpsecscan https://example.com</code>\n", encoding="utf-8")
    assert any("without --quiet" in p for p in mod.check_site(ROOT, tmp_path))

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN = [
    chr(0x2014),  # em dash
    chr(0x2013),  # en dash
    "in " + "today's landscape",
    "comprehen" + "sive",
]

SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".pytest_cache"}
TEXT_SUFFIXES = {
    ".md", ".yaml", ".yml", ".py", ".jsonl", ".json", ".svg", ".txt", ".toml", ".cfg", ".ini", ""
}


def candidate_files():
    tracked = []
    try:
        result = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=ROOT,
            capture_output=True,
            check=True,
        )
        tracked = [ROOT / p for p in result.stdout.decode("utf-8").split("\0") if p]
    except (OSError, subprocess.CalledProcessError):
        tracked = []
    if tracked:
        return [p for p in tracked if p.is_file()]
    files = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(ROOT).parts):
            continue
        files.append(path)
    return files


def test_style_gate():
    files = candidate_files()
    assert files, "no files found to scan"
    problems = []
    for path in files:
        if path.suffix.lower() not in TEXT_SUFFIXES:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        lowered = text.lower()
        for needle in FORBIDDEN:
            haystack = lowered if needle.isascii() else text
            if needle in haystack:
                problems.append(f"{path.relative_to(ROOT)}: contains {needle!r}")
    assert problems == [], "\n".join(problems)


def test_guides_count():
    guides = sorted((ROOT / "guides").glob("*.md"))
    assert len(guides) == 7

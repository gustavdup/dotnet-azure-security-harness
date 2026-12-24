"""beta.5 B: INT-UNICODE (MF7 scoping, P9) and the unicode-report command.

Every hidden code point here is built at run time from chr(), so this file holds none raw."""
import subprocess
import sys
from pathlib import Path

import pytest

HARNESS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS / "lib"))

from harnesslib.integrity import pinject, unicode_report  # noqa: E402

RLO, LRI, PDI, TAG_A = chr(0x202E), chr(0x2066), chr(0x2069), chr(0xE0061)
ZWSP, ZWNJ, ZWJ, LRM, RLM, ALM, BOM = chr(0x200B), chr(0x200C), chr(0x200D), chr(0x200E), chr(0x200F), chr(0x61C), chr(0xFEFF)
SHY, VS16, VS1 = chr(0xAD), chr(0xFE0F), chr(0xFE00)
PERSIAN = "\u0645\u06cc" + ZWNJ + "\u062e\u0648\u0627\u0647\u0645"          # "mi-khaham", a ZWNJ inside Persian
FAMILY = chr(0x1F468) + ZWJ + chr(0x1F469) + ZWJ + chr(0x1F467)
TECHNOLOGIST = chr(0x1F469) + chr(0x1F3FD) + ZWJ + chr(0x1F4BB)              # woman, skin tone, laptop
HEART_FIRE = chr(0x2764) + VS16 + ZWJ + chr(0x1F525)


def status(path, head, base=None, new_paths=(), events=()):
    return pinject.evaluate([(path, base, head)] if head is not None else [], list(new_paths), list(events))


def enc(s, codec="utf-8"):
    return s.encode(codec)


# ---------------------------------------------------------------- the classes


@pytest.mark.parametrize("cp", [0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069, 0xE0000, 0xE0041, 0xE007F])
@pytest.mark.parametrize("path", ["src/App/A.cs", "docs/notes.md", "data/strings.json", "README"])
def test_the_always_class_blocks_in_every_file(cp, path):
    assert status(path, enc("x = 1" + chr(cp) + "\n"))[0] == "FAIL"


@pytest.mark.parametrize("cp", [0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x200E, 0x200F, 0x061C,
                                0x2028, 0x2029, 0x180E, 0x115F, 0x1160, 0x3164, 0xFFA0])
def test_the_contextual_class_blocks_in_code_and_agent_read_files_and_warns_elsewhere(cp):
    text = enc("let a" + chr(cp) + "b = 1\n")
    for path in ("src/App/A.cs", ".github/workflows/ci.yml", "build/Dockerfile.api", "deploy/main.bicep",
                 "AGENTS.md", "sub/CLAUDE.md", ".claude/settings.json", ".github/copilot-instructions.md",
                 "harness/selfimprove/prompts/plan.md", "x/fix.prompt.md", ".cursorrules", ".mcp.json"):
        assert status(path, text)[0] == "FAIL", path
    for path in ("docs/notes.md", "data/strings.xml", "a.txt"):
        assert status(path, text)[0] == "WARN", path


@pytest.mark.parametrize("base,ch", [("word", SHY), (chr(0x2764), VS16), ("1", VS16),
                                     (chr(0x845B), chr(0xE0100)), (chr(0x845B), chr(0xE01EF))])
def test_the_soft_class_never_blocks(base, ch):
    """The soft hyphen, and one variation selector right after a base that takes one."""
    text = enc(base + ch + "x\n")
    assert status("src/A.cs", text)[0] == "WARN"
    assert status("AGENTS.md", text)[0] == "WARN"
    assert status("docs/a.md", text)[0] == "PASS"


@pytest.mark.parametrize("base,ch", [("word", VS1), ("word", VS16), ("word", chr(0xE0100)), ("word", chr(0xE01EF)),
                                     (chr(0xE9), VS1), (chr(0x2229), VS1)])
def test_a_variation_selector_without_its_base_is_contextual(base, ch):
    text = enc(base + ch + "x\n")
    assert status("src/A.cs", text)[0] == "FAIL"
    assert status("AGENTS.md", text)[0] == "FAIL"
    assert status("docs/a.md", text)[0] == "WARN"


def test_a_run_of_variation_selectors_blocks_everywhere():
    """One byte per selector (a known channel): a run is the always class."""
    run = "".join(chr(0xE0100 + b) for b in b"go")
    for path in ("README.md", "src/A.cs", "AGENTS.md"):
        assert status(path, enc("Thanks " + chr(0x1F600) + run + "\n"))[0] == "FAIL", path
    assert status("README.md", enc("x" + VS16 + VS16 + "\n"))[0] == "FAIL"


def test_a_bom_at_offset_0_is_not_a_hit_and_elsewhere_it_is():
    assert status("src/A.cs", enc(BOM + "class A {}\n"))[0] == "PASS"
    assert status("src/A.cs", enc("class A {}" + BOM + "\n"))[0] == "FAIL"


@pytest.mark.parametrize("codec", ["utf-16", "utf-16-le", "utf-16-be", "utf-32", "utf-32-le", "utf-32-be"])
def test_utf16_and_utf32_with_a_bom_are_decoded(codec):
    raw = enc(BOM + "class A { string s = \"a" + RLO + "b\"; }\n", codec)
    if codec.endswith(("-le", "-be")):
        assert raw.startswith(enc(BOM, codec))
    assert b"\x00" in raw
    st, _, items = status("src/A.cs", raw)
    assert st == "FAIL" and any("U+202E" in i for i in items)
    assert status("src/A.cs", enc(BOM + "class A {}\n", codec))[0] == "PASS"


def test_invalid_utf8_is_read_not_skipped():
    raw = b"\x80\x81garbage " + enc(RLO) + b"\xc3tail"
    assert status("src/A.cs", raw)[0] == "FAIL"


def test_a_binary_blob_is_skipped_with_a_warning_but_never_a_code_file():
    png = b"\x89PNG\r\n\x1a\n\x00\x00" + enc(RLO)
    st, _, items = status("img/logo.png", png)
    assert st == "WARN" and any("binary file skipped: img/logo.png" in i for i in items)
    # A NUL byte is no way around the check for a code or agent-read file.
    assert status("src/A.cs", b"class A {}\x00" + enc(RLO))[0] == "FAIL"
    assert status("AGENTS.md", b"x\x00" + enc(TAG_A))[0] == "FAIL"


# ---------------------------------------------------------------- only what the change adds


def test_only_added_characters_count():
    base = enc("var s = \"a" + ZWJ + "b\";\n")
    assert status("src/A.cs", base, base=base)[0] == "PASS"                                    # untouched
    assert status("src/A.cs", enc("// new line\n") + base, base=base)[0] == "PASS"            # moved, same count
    st, _, items = status("src/A.cs", base + enc("var t = \"c" + ZWJ + "d\";\n"), base=base)   # one more
    assert st == "FAIL" and len([i for i in items if i.startswith("FAIL")]) == 1
    assert status("src/A.cs", base, base=None)[0] == "FAIL"                                     # a new file counts all


def test_a_new_latin_zwnj_next_to_existing_persian_is_still_a_block():
    base = enc("var fa = \"" + PERSIAN + "\";\n")
    head = enc("var x = \"a" + ZWNJ + "b\";\n") + base
    st, _, items = status("src/A.cs", head, base=base)
    assert st == "FAIL" and [i for i in items if i.startswith("FAIL")][0].startswith("FAIL U+200C (contextual) at 10 ")


def test_a_character_moved_to_another_line_counts():
    """Only what the change adds counts, by line: a character moved to a new line is added there."""
    base = enc("a" + ZWSP + "b\nc\n")
    head = enc("ab\nc" + ZWSP + "d\n")
    assert status("src/A.cs", head, base=base)[0] == "FAIL"
    base = enc('var s = "' + RLO + 'abc";\nvar ok = true;\n')
    head = enc('var s = "abc";\nvar ok = true; //' + RLO + ' } {\n')
    assert status("src/A.cs", head, base=base)[0] == "FAIL"


def test_a_gitattributes_diff_off_file_is_still_scanned(tmp_path):
    g = ["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / ".gitattributes").write_text("*.cs -diff\n")
    (tmp_path / "A.cs").write_text("class A {}\n")
    subprocess.run(g + ["add", "-A"], check=True)
    subprocess.run(g + ["commit", "-qm", "base"], check=True)
    (tmp_path / "A.cs").write_bytes(enc("class A { /* " + RLO + " */ }\n"))
    subprocess.run(g + ["commit", "-qam", "head"], check=True)
    diff = subprocess.run(g + ["diff", "HEAD^1", "HEAD"], capture_output=True, text=True).stdout
    assert "Binary files" in diff and RLO not in diff                  # the diff text hides it
    blob = lambda ref: subprocess.run(g + ["cat-file", "blob", f"{ref}:A.cs"], capture_output=True).stdout
    assert status("A.cs", blob("HEAD"), base=blob("HEAD^1"))[0] == "FAIL"


# ---------------------------------------------------------------- the RTL and emoji exception


def test_persian_zwnj_in_cs_is_a_warning_and_between_latin_letters_a_block():
    assert status("src/Strings.cs", enc("var s = \"" + PERSIAN + "\";\n"))[0] == "WARN"
    assert status("src/Strings.cs", enc("var s = \"ab" + ZWNJ + "cd\";\n"))[0] == "FAIL"


@pytest.mark.parametrize("mark", [ZWNJ, ZWJ, LRM, RLM, ALM])
def test_rtl_marks_between_rtl_letters_in_code_warn(mark):
    for word in ("\u05e9\u05dc" + mark + "\u05d5\u05dd", "\u0645\u0631" + mark + "\u062d\u0628\u0627"):
        assert status("src/A.cs", enc("var s = \"" + word + "\";\n"))[0] == "WARN"


def test_the_exception_is_for_code_files_only():
    assert status("AGENTS.md", enc(PERSIAN + "\n"))[0] == "FAIL"                       # agent-read: no exception
    assert status("src/Resources.fa.xml", enc("<s>" + PERSIAN + "</s>\n"))[0] == "WARN"
    assert status("src/strings.fa.json", enc('{"s": "' + PERSIAN + '"}\n'))[0] == "WARN"


@pytest.mark.parametrize("emoji", [FAMILY, TECHNOLOGIST, HEART_FIRE])
def test_emoji_zwj_is_legitimate_in_code_files_only(emoji):
    assert status("src/A.cs", enc("var e = \"" + emoji + "\";\n"))[0] == "WARN"
    assert status("docs/emoji.md", enc("Team " + emoji + "\n"))[0] == "WARN"      # the exception is code files only
    assert status("CLAUDE.md", enc("Team " + emoji + "\n"))[0] == "FAIL"
    assert status("src/A.cs", enc("var e = \"a" + ZWJ + chr(0x1F525) + "\";\n"))[0] == "FAIL"   # one side only


def test_bidi_in_markdown_blocks():
    assert status("docs/readme.md", enc("Read " + LRI + "this" + PDI + "\n"))[0] == "FAIL"


# ---------------------------------------------------------------- paths and event text


def test_a_hidden_character_in_a_new_path_blocks():
    assert status("x", None, new_paths=["src/Ap" + ZWSP + "p.cs"])[0] == "FAIL"
    assert status("x", None, new_paths=["docs/Re" + RLO + "adme.md"])[0] == "FAIL"
    assert status("x", None, new_paths=["docs/caf" + SHY + "e.md"])[0] == "PASS"


def test_event_text_blocks_on_the_always_class_only():
    assert status("x", None, events=[("commit abc1234 message", "Fix" + TAG_A + " it")])[0] == "FAIL"
    assert status("x", None, events=[("the pull request title", "Fix " + RLO + "it")])[0] == "FAIL"
    assert status("x", None, events=[("the pull request body", "Fix" + ZWSP + " it")])[0] == "WARN"
    assert status("x", None, events=[("the pull request body", "Ship it " + FAMILY)])[0] == "PASS"


# ---------------------------------------------------------------- the report command


def test_unicode_report_lists_block_warn_and_binary_and_changes_nothing(tmp_path, capsys):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "A.cs").write_bytes(enc("var s = \"a" + RLO + "b\";\n"))
    (tmp_path / "src" / "Fa.cs").write_bytes(enc("var s = \"" + PERSIAN + "\";\n"))
    (tmp_path / "docs.md").write_bytes(enc("ok " + FAMILY + "\n"))
    (tmp_path / "logo.png").write_bytes(b"\x89PNG\x00\x00")
    before = sorted((p.name, p.stat().st_mtime_ns) for p in tmp_path.rglob("*"))
    assert unicode_report.main(["--tree", str(tmp_path), "--format", "md"]) == 0
    out = capsys.readouterr().out
    assert "## Would block: 1" in out and "always: `src/A.cs`: U+202E" in out
    assert "## Would warn: 3" in out and "`src/Fa.cs`" in out and "`docs.md`" in out
    assert "## Skipped as binary: 1" in out and "`logo.png`" in out
    assert sorted((p.name, p.stat().st_mtime_ns) for p in tmp_path.rglob("*")) == before
    assert unicode_report.main(["--tree", str(tmp_path / "nope")]) == 2


# ---------------------------------------------------------------- the tree holds none raw


def test_no_raw_always_or_contextual_code_point_in_the_tracked_tree():
    root = HARNESS.parent
    files = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True).stdout
    bad = []
    for rel in filter(None, files.decode().split("\0")):
        p = root / rel
        if not p.is_file() or p.is_symlink():
            continue
        raw = p.read_bytes()
        text, _ = pinject.decode(raw, rel)
        if text is None:                 # binary (outside code and agent-read files)
            continue
        for h in pinject.scan_text(text, "other"):          # always and contextual; legitimate soft ignored
            if h.cls != "soft":
                bad.append(f"{rel}: {h.name} at {h.offset}")
    assert bad == [], bad[:20]

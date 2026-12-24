"""Print the API of each module whose signatures a change adds or alters: what
other files can use, with no comments, no bodies, nothing private and no tests.
Lines the change adds start with `+`; what only moved doesn't. The types those
lines mention from other modules come last.

usage: python3 -I api.py <base commit>    (from the root of the worktree)

It reads the source as text, so it shows the code of every OS, and it relies on
the layout rustfmt gives it.
"""
import io
import re
import subprocess
import sys
import tarfile
from collections import Counter
from pathlib import Path

VIS = r"pub(?:\([^)]*\))?"
KIND = re.compile(
    rf"(?:{VIS} )?(?:default |async |unsafe |const |extern \S+ )*"
    r"(fn|struct|enum|union|trait|impl|mod|const|static|type|use)\b"
)
# Traits whose impls say nothing about how a type is used.
QUIET = r"(Drop|Debug|fmt::Debug|std::fmt::Debug|PartialEq|Eq|Hash)\b"
TOKEN = re.compile(
    r"""//[^\n]* | b?r(?P<hash>\#*)".*?"(?P=hash) | b?"(?:\\.|[^"\\])*"
        | '(?:\\[^\n]{1,10}?|[^\\'\n])'""",
    re.S | re.X,
)


def blank(source):
    """The source without its comments, its strings and characters emptied."""
    return TOKEN.sub(lambda m: "" if m[0].startswith("//") else '""', source)


def close(s, i):
    """Just past the bracket that closes the one at `s[i]`."""
    depth = 0
    for j in range(i, len(s)):
        depth += (s[j] in "([{") - (s[j] in ")]}")
        if depth == 0:
            return j + 1
    return len(s)


def items(s):
    """The attributes, header and body (`None` without one) of each item."""
    i = 0
    while True:
        attributes = ""
        while m := re.compile(r"\s*#!?(?=\[)").match(s, i):
            i = close(s, m.end())
            attributes += s[m.end() : i]
        start = i
        while i < len(s) and s[i] not in "{;":
            i = close(s, i) if s[i] in "([" else i + 1
        if i >= len(s):
            return
        header, body = tidy(s[start:i]), None
        if s[i] == "{":
            end = close(s, i)
            if re.match(rf"({VIS} )?(use|const|static|type)\b(?! (\w+ )*fn\b)", header):
                end = s.index(";", end)
                header = tidy(s[start:end])
            else:
                body = s[i + 1 : end - 1]
            i = end - 1
        i += 1
        yield attributes, header, body


def tidy(s):
    s = " ".join(s.split())
    s = re.sub(r"([(\[]) | (?=[)\]])", lambda m: m[1] or "", s)
    return re.sub(r",(?=[)\]])", "", s)


def parts(body):
    """The fields or variants between commas, without their attributes."""
    found, depth, last = [], 0, 0
    for i, c in enumerate(body + ","):
        depth += (c in "([{<") - (c in ")]}" or (c == ">" and body[i - 1] not in "-="))
        if c == "," and depth == 0:
            found.append(tidy(re.sub(r"#\[[^\]]*\]", "", body[last:i])))
            last = i + 1
    return [part for part in found if part]


def outline(source, inside_trait=False):
    """The lines of one module's API, each with the type it belongs to."""
    lines, private = [], set()
    for attributes, header, body in items(source):
        kind = KIND.match(header)
        if not kind or re.search(r"cfg\((all\()?test\b", attributes):
            continue
        kind = kind[1]
        if kind == "impl":
            target = re.sub(r".* for (?!<)", "", header)
            name = re.search(r"[A-Z]\w*", re.sub(r"^impl(<.*?>)? ", "", target))
            name = name[0] if name else ""
            if re.search(r" for (?!<)", header):
                if not re.match(rf"impl(<.*?>)? {QUIET}", header):
                    lines.append((name, header))
            elif methods := outline(body):
                lines += block(name, header, [line for _, line in methods])
            continue
        name = re.search(r"\w+", header[KIND.match(header).end() :])
        name = name[0] if name else ""
        if not inside_trait and not re.match(VIS, header):
            if kind in ("struct", "enum", "union"):
                private.add(name)
            continue
        tuple_struct = re.match(rf"({VIS} )?struct \w+(<.*>)?(?=\()", header)
        if tuple_struct:
            start = tuple_struct.end()
            end = close(header, start)
            fields = [f if re.match(VIS, f) else "_" for f in parts(header[start + 1 : end - 1])]
            lines.append((name, f"{header[:start]}({', '.join(fields)}){header[end:]};"))
        elif kind == "struct" and body is not None:
            fields = parts(body)
            shown = [field for field in fields if re.match(VIS, field)]
            hidden = [".."] if len(shown) < len(fields) else []
            lines += block(name, header, [f"{field}," for field in shown] + hidden)
        elif kind in ("enum", "union"):
            lines += block(name, header, [f"{part}," for part in parts(body)])
        elif kind == "trait":
            lines += block(name, header, [line for _, line in outline(body, True)])
        elif kind == "mod" and body is not None:
            lines += block(name, header, [line for _, line in outline(body)])
        elif kind != "mod":
            value = kind in ("const", "static")
            lines.append((name, (header.split(" =")[0] if value else header) + ";"))
    return [(name, line) for name, line in lines if name not in private]


def block(name, header, inner):
    return [(name, line) for line in (f"{header} {{", *(f"    {i}" for i in inner), "}")]


def modules(files):
    """The outline of each module that isn't a test's."""
    paths, tests = {}, set()
    for file, source in files.items():
        path = re.sub(r"(^|/)(mod|lib)$", "", file[len("src/") : -len(".rs")])
        paths[path] = source
        for m in re.finditer(r"#\[cfg\(test\)\]\s*(?:#\[.*\]\s*)*(?:pub\S* )?mod (\w+);", source):
            tests.add(f"{path}/{m[1]}".lstrip("/"))
    return {
        path.replace("/", "::") or "crate": outline(blank(source))
        for path, source in paths.items()
        if not any(path == test or path.startswith(f"{test}/") for test in tests)
    }


def main(base):
    archive = subprocess.run(["git", "archive", base, "src"], stdout=subprocess.PIPE)
    if archive.returncode:
        sys.exit(f"git can't read src/ at {base}")
    with tarfile.open(fileobj=io.BytesIO(archive.stdout)) as tar:
        before = modules(
            {m.name: tar.extractfile(m).read().decode() for m in tar if m.name.endswith(".rs")}
        )
    after = modules({str(f): f.read_text() for f in sorted(Path("src").rglob("*.rs"))})

    grown = Counter(entry for lines in after.values() for entry in lines)
    grown -= Counter(entry for lines in before.values() for entry in lines)
    added = {
        module: {entry for entry in lines if entry in grown and entry not in before.get(module, [])}
        for module, lines in after.items()
    }
    changed = [module for module in after if added[module]]
    if not changed:
        sys.exit("No signature that another file can see is new or altered.")

    seen, mentioned = set(), set()
    for module in changed:
        print(f"// {module}")
        for name, line in after[module]:
            new = (name, line) in added[module]
            print("+ " if new else "  ", line, sep="")
            seen.add(name)
            if new:
                mentioned |= set(re.findall(r"(?<!::)\b[A-Z]\w+", line))
        print()

    for module, lines in after.items():
        wanted = [(n, line) for n, line in lines if n in mentioned - seen and "use " not in line]
        if module not in changed and wanted:
            print(f"// {module}, in part: mentioned above")
            print(*(f"  {line}" for _, line in wanted), sep="\n", end="\n\n")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python3 -I api.py <base commit>")
    main(sys.argv[1])

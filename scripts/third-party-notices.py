#!/usr/bin/env python3
"""Writes the licence texts of everything a package contains to one file.

usage: third-party-notices.py OUTPUT BUILD_DIR [NAME=LICENCE_FILE_OR_DIR ...]

Taken from the build tree: the CMake dependencies (_deps/*-src), the bundled fonts and
the Rust crates Slint's library is built from (cargo metadata, needs cargo). The native
libraries (ICU, OpenSSL...) are given as NAME=PATH.
"""

import json
import pathlib
import re
import subprocess
import sys

LICENCE = re.compile(r"^(licen[cs]e|copying|notice|copyright)", re.IGNORECASE)
REPO = pathlib.Path(__file__).resolve().parent.parent


def licence_files(path: pathlib.Path) -> list[pathlib.Path]:
    if path.is_file():
        return [path]
    return sorted(p for p in path.iterdir() if p.is_file() and LICENCE.match(p.name))


def main() -> None:
    output, build = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    # The same text (MIT, Apache-2.0...) comes with hundreds of crates: written once.
    texts: dict[str, list[str]] = {}
    without_text: list[str] = []

    def add(name: str, files: list[pathlib.Path], licence: str = "") -> None:
        label = f"{name} ({licence})" if licence else name
        if not files:
            without_text.append(label)
        for f in files:
            text = f.read_text(encoding="utf-8", errors="replace").strip()
            names = texts.setdefault(text, [])
            if label not in names:
                names.append(label)

    for arg in sys.argv[3:]:
        name, path = arg.split("=", 1)
        files = licence_files(pathlib.Path(path))
        if not files:
            sys.exit(f"no licence file for {name} in {path}")
        add(name, files)

    for name in ("coro_ldap", "capy", "corosio"):
        files = licence_files(build / "_deps" / f"{name}-src")
        if not files:
            sys.exit(f"no licence file for {name}: is {build} a complete build tree?")
        add(name.replace("_", "-"), files)

    slint = build / "_deps" / "slint-src"
    add("Slint, used under its Royalty-free License 2.0, https://slint.dev",
        [slint / "LICENSES" / "LicenseRef-Slint-Royalty-free-2.0.md"])
    add("Inter (font)", [REPO / "ui/fonts/LICENSE-Inter.txt"])
    add("JetBrains Mono (font)", [REPO / "ui/fonts/LICENSE-JetBrainsMono.txt"])
    add("Lucide (icons)", [REPO / "packaging/LICENSE-Lucide.txt"])

    metadata = json.loads(subprocess.run(
        ["cargo", "metadata", "--format-version=1", "--manifest-path", str(slint / "api/cpp/Cargo.toml")],
        check=True, stdout=subprocess.PIPE, encoding="utf-8").stdout)
    packages = {p["id"]: p for p in metadata["packages"]}
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    todo = [i for i, p in packages.items() if p["name"] == "slint-cpp"]
    if not todo:
        sys.exit("slint-cpp not found in cargo metadata")
    seen = set(todo)
    while todo:
        for dep in nodes[todo.pop()]["deps"]:
            linked = any(kind["kind"] is None for kind in dep["dep_kinds"])
            if linked and dep["pkg"] not in seen:
                seen.add(dep["pkg"])
                todo.append(dep["pkg"])
    for p in sorted((packages[i] for i in seen), key=lambda p: (p["name"], p["version"])):
        if p["source"] is None:
            continue  # Slint's own crates
        add(f"{p['name']} {p['version']}", licence_files(pathlib.Path(p["manifest_path"]).parent), p["license"] or "")

    with output.open("w", encoding="utf-8", newline="\n") as out:
        out.write("coro-ldap-browser contains the third-party software below, under these licences.\n"
                  "The Rust crates are those Slint can use on any platform; not all are in every package.\n")
        for text, names in texts.items():
            out.write(f"\n{'=' * 80}\n" + "\n".join(names) + f"\n{'-' * 80}\n\n{text}\n")
        if without_text:
            out.write(f"\n{'=' * 80}\nPublished without a licence file, under the licence named:\n\n"
                      + "\n".join(without_text) + "\n")
    print(f"{output}: {len(texts)} licence texts")


if __name__ == "__main__":
    main()

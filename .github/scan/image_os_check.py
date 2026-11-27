#!/usr/bin/env python3
"""Check a container image's first layer holds AlmaLinux's packages and
nothing else, for gate.sh (DDB-457), and say which of its files are exactly
a package's.

    image_os_check.py <layer> <files.tsv> <packages.tsv> <image-packages.txt> <generated.txt> <classes.tsv>

<layer> is the first layer, unpacked (image_unpack.py). gate.sh reads its rpm
database with rpm (no chroot, nothing run from the image) into:

  files.tsv      a line per packaged file: NEVRA, digest algorithm, path,
                 digest, size, mode (octal), link target, flags (rpm's
                 fflags) and state
  packages.tsv   a line per package: NEVRA and source package

Checked, each fatal:
  - the packages are exactly the ones image-packages.txt lists for the image
    (its lines above "Our binaries"), each with the same source package: the
    published list, and the sources published with it, are of what ships;
  - every file digest is SHA-256;
  - every file and symlink in the layer is a package's, the same bytes or the
    same target, but for a file the package declares as made by its install
    scripts (%ghost), a configuration file (%config, which they may edit),
    and the files generated.txt names, each of the type it gives;
  - every file and symlink a package installed is there, as a file or a
    symlink as packaged.

Writes classes.tsv, a line per file and symlink: "<path> TAB <class> TAB
<rules it skips>". Only a "package" file, byte for byte the package's, is
AlmaLinux's own, and gate.sh scans it with only the rules that are about us
(custom_rules.py, os-text). Every other one ("ghost", "config",
"generated") gets every rule but those its generated.txt entry names, the
narrow exceptions an upstream file's content always trips.

Paths in the rpm database name the folders a package owns (/lib64, /sbin);
in the layer those may be symlinks (/lib64 -> usr/lib64), so each is followed
inside the layer first.

The file digests come from the layer's own rpm database: this checks the
files against it, and the package list against what the build listed, not
the database against AlmaLinux's signed packages (see publish/README.md).
"""
import fnmatch
import hashlib
import os
import stat
import sys

SHA256 = "8"   # rpm's PGPHASHALGO_SHA256
NORMAL = 0     # rpm's RPMFILE_STATE_NORMAL: installed as packaged
TYPES = {"file", "empty", "symlink"}
RULES = {"email", "private-ip", "key-file"}
problems = 0


def problem(msg):
    global problems
    problems += 1
    print(f"os layer: {msg}")


def read_tsv(path, fields):
    with open(path, encoding="utf-8", errors="surrogateescape") as f:
        for line in f:
            row = line.rstrip("\n").split("\t")
            if len(row) == fields:
                yield row


def listed_packages(path):
    """{NEVRA: source package} for the image's own packages: the lines above
    the "Our binaries" comment, the first of image-packages.txt's own."""
    out = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.startswith("#"):
                if "Our binaries" in line:
                    break
                continue
            parts = line.split()
            if len(parts) >= 2:
                out[parts[0]] = parts[1]
    return out


def read_generated(path):
    """[(pattern, type, skipped rules)] from generated.txt: "<path> <type>
    [<rule>,...]" a line. A pattern is a path, or one with * for one part of a
    name (never across a /)."""
    entries = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            parts = line.split("#", 1)[0].split()
            if not parts:
                continue
            if len(parts) not in (2, 3) or not parts[0].startswith("/") or parts[1] not in TYPES:
                sys.exit(f"image_os_check.py: {path}:{n}: not \"<path> file|empty|symlink [rules]\"")
            skips = set(parts[2].split(",")) if len(parts) == 3 else set()
            if skips - RULES:
                sys.exit(f"image_os_check.py: {path}:{n}: unknown rules {sorted(skips - RULES)}")
            entries.append((parts[0], parts[1], skips))
    return entries


def generated_entry(path, st, entries):
    """The generated.txt entry for path (a "/..." path), or None. A path that
    matches an entry of another type is a problem, and gets None."""
    for pattern, kind, skips in entries:
        if pattern.count("/") != path.count("/") or not fnmatch.fnmatchcase(path, pattern):
            continue
        ok = {"symlink": stat.S_ISLNK(st.st_mode),
              "file": stat.S_ISREG(st.st_mode),
              "empty": stat.S_ISREG(st.st_mode) and st.st_size == 0}[kind]
        if ok:
            return kind, skips
        problem(f"{path} is listed in generated.txt as {kind}, and isn't one")
        return None
    return None


def in_layer(layer, name):
    """name, as rpm records it, as a path relative to the layer, following
    the symlinked folders on the way (never the last part), inside the layer:
    .. stops at its root."""
    parts = [p for p in name.split("/") if p]
    rel = []
    hops = 0
    while parts:
        part = parts.pop(0)
        if part == ".":
            continue
        if part == "..":
            if rel:
                rel.pop()
            continue
        cand = rel + [part]
        if parts and hops < 40 and os.path.islink(os.path.join(layer, *cand)):
            hops += 1
            target = os.readlink(os.path.join(layer, *cand))
            parts = [p for p in target.split("/") if p] + parts
            if target.startswith("/"):
                rel = []
            continue
        rel = cand
    return "/".join(rel)


def same_as_package(full, st, entries):
    for nevra, digest, size, mode, link, flags, state in entries:
        if stat.S_ISLNK(st.st_mode) and stat.S_ISLNK(mode) and os.readlink(full) == link:
            return True
        if stat.S_ISREG(st.st_mode) and stat.S_ISREG(mode) and st.st_size == size:
            with open(full, "rb") as f:
                if hashlib.sha256(f.read()).hexdigest() == digest:
                    return True
    return False


def classify(full, rel, entries, generated):
    """(class, skipped rules) for a file of the layer, or None, having said
    why, if it may not be there."""
    st = os.lstat(full)
    path = "/" + rel
    if entries and same_as_package(full, st, entries):
        return "package", set()
    listed = generated_entry(path, st, generated)
    if entries and any("g" in e[5] for e in entries):
        return "ghost", listed[1] if listed else set()
    if entries and stat.S_ISREG(st.st_mode) and any("c" in e[5] for e in entries):
        return "config", listed[1] if listed else set()
    if listed:
        return "generated", listed[1]
    if entries:
        problem(f"{path} differs from {entries[0][0]}'s")
    else:
        problem(f"{path} is not from any package")
    return None


def check_packages(packages_tsv, listed_path):
    have = {nevra: src for nevra, src in read_tsv(packages_tsv, 2)}
    want = listed_packages(listed_path)
    if not have:
        problem("no packages in the layer's rpm database")
    for nevra in sorted(set(have) - set(want)):
        problem(f"{nevra} is in the image but not in image-packages.txt")
    for nevra in sorted(set(want) - set(have)):
        problem(f"{nevra} is in image-packages.txt but not in the image")
    for nevra in sorted(set(have) & set(want)):
        if have[nevra] != want[nevra]:
            problem(f"{nevra}: source package {have[nevra]}, not {want[nevra]} as image-packages.txt says")
    return len(have)


def read_owned(layer, files_tsv):
    owned = {}
    for nevra, algo, name, digest, size, mode, link, flags, state in read_tsv(files_tsv, 9):
        if name == "(none)":
            continue
        if algo != SHA256:
            problem(f"{nevra}: file digests are not SHA-256 (algorithm {algo})")
        owned.setdefault(in_layer(layer, name), []).append(
            (nevra, digest, int(size), int(mode, 8), link, flags, int(state)))
    return owned


def kind(mode):
    return {stat.S_IFREG: "file", stat.S_IFLNK: "symlink", stat.S_IFDIR: "folder"}.get(
        stat.S_IFMT(mode), "special file")


def check_present(layer, owned):
    """Every file and symlink a package installed is in the layer, as a file
    or a symlink as packaged: a folder in its place would pass the walk in
    main, which classifies files and symlinks only."""
    for rel, entries in sorted(owned.items()):
        needed = [e for e in entries if e[6] == NORMAL and "g" not in e[5] and "m" not in e[5]
                  and (stat.S_ISREG(e[3]) or stat.S_ISLNK(e[3]))]
        if not needed:
            continue
        full = os.path.join(layer, rel)
        if not os.path.lexists(full):
            problem(f"/{rel} of {needed[0][0]} is missing")
            continue
        have = os.lstat(full).st_mode
        if all(stat.S_IFMT(e[3]) != stat.S_IFMT(have) for e in needed):
            problem(f"/{rel} of {needed[0][0]} is a {kind(have)}, not the {kind(needed[0][3])} it packaged")


def main(argv):
    if len(argv) != 6:
        print(__doc__, file=sys.stderr)
        return 2
    layer, files_tsv, packages_tsv, listed_path, generated_path, classes_path = argv
    npkg = check_packages(packages_tsv, listed_path)
    owned = read_owned(layer, files_tsv)
    generated = read_generated(generated_path)
    check_present(layer, owned)

    counts = {}
    with open(classes_path, "w", encoding="utf-8", errors="surrogateescape") as out:
        for dirpath, dirs, names in os.walk(layer):
            for n in names + [d for d in dirs if os.path.islink(os.path.join(dirpath, d))]:
                full = os.path.join(dirpath, n)
                rel = os.path.relpath(full, layer)
                found = classify(full, rel, owned.get(rel), generated)
                if found:
                    kind, skips = found
                    counts[kind] = counts.get(kind, 0) + 1
                    out.write(f"{rel}\t{kind}\t{','.join(sorted(skips))}\n")
    print("os layer: " + ", ".join(f"{v} {k}" for k, v in sorted(counts.items())) + f"; {npkg} packages")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

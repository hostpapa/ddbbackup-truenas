#!/usr/bin/env python3
"""Unpack a container image saved with `docker save` for gate.sh (DDB-457).

    image_unpack.py <image tarball> <out dir>

The tarball may be gzipped. Writes into <out dir>:

  layer0/, layer1/, ...  each layer's files in a folder of its own, in the
                         order the image stacks them. A file a later layer
                         replaces is still in its own layer's folder: the
                         published image holds it too.
  meta/                  every other file of the tarball (the image's
                         configuration, with its labels, environment and build
                         history, and the manifests), at its own path, to be
                         scanned as text: they are published with it.
  headers/               a text file per tar read (layer<N>.txt, and
                         tarball.txt), with what each entry's header says
                         besides its content: link target, owner and group
                         names, and extended (PAX) records such as xattrs.
                         Beside each, <name>.raw.txt: every byte of that tar
                         but its files' content, as text (runs of NULs and
                         control characters become line breaks), with the
                         name, comment and extra field of each gzip header:
                         a header block's own fields stay in the tarball
                         even where a PAX record overrides them, and a tar
                         reader shows only the record. Published too, so
                         scanned too.
  layers.txt             "layer<N> <files> <links> <the tarball's name for it>"

Only content is kept: files are written 644 (755 if executable), folders 755,
owned by whoever runs this; a symlink is written as a symlink and never
followed, and nothing is written through one. A hard link becomes a copy.

Exits 1, having printed "image: <problem>" for each, if the image can't be
checked as it is:
  - the tarball doesn't hold exactly one image with at least one layer, or
    misses a file its manifest names, or a layer isn't the one the image's
    configuration names (its SHA-256, unpacked, is the configuration's
    diff_id: what docker load checks, so the layers scanned are the ones that
    run);
  - anything but zero bytes after a tar's end-of-archive marker (the layer's,
    or the tarball's): it is published, and docker load reads past it, but
    a tar reader stops at the marker, so nothing here would see it; or in
    the padding after a file's content, which a tar reader skips;
  - a global PAX header: Python's tarfile applies it to every later entry
    (a path, a size), Go's (docker's) to none, so the two would read
    different files;
  - an entry with no name that isn't a folder, or a sparse file;
  - a path that is absolute or climbs out (..), or that goes through a
    symlink;
  - the same path twice in a layer (the tarball would hold both copies, and
    only the last would be checked);
  - a whiteout (.wh.*): it hides an earlier layer's file from a running
    container, not from whoever reads the tarball;
  - a device, fifo or socket, but for /dev/null in the first layer, which
    dnf leaves in an installroot;
  - a metadata file over 1 MiB.
"""
import contextlib
import gzip
import hashlib
import json
import os
import re
import shutil
import sys
import tarfile
import zlib

MAX_META = 1024 * 1024
problems = 0
# What problem() says it's about. webui_unpack.py, which uses this file's
# checks for a package's page, sets its own.
LABEL = "image"


def problem(msg):
    global problems
    problems += 1
    print(f"{LABEL}: {msg}")


def shown(name):
    """A name to print, as gate.sh's shown() prints one: spaces, colons and
    control characters become "?". The gate's redaction masks a key file's
    name a path at a time, and a path ends at a space, a colon or a line
    break, so a name must reach it whole."""
    return re.sub(r"[\s:\x00-\x1f\x7f]", "?", str(name))


def clean_name(name):
    """The member's path relative to its archive's root, or None if it is
    absolute or climbs out."""
    if "\0" in name:
        return None
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if name.startswith("/") or ".." in parts:
        return None
    return "/".join(parts)


def through_link(root, rel):
    """True if a folder on the way to rel (inside root) is a symlink."""
    path = root
    for part in rel.split("/")[:-1]:
        path = os.path.join(path, part)
        if os.path.islink(path):
            return True
    return False


def gzipped(path):
    with open(path, "rb") as raw:
        return raw.read(2) == b"\x1f\x8b"


def open_stream(path):
    """The file at path, read through gzip if it is gzipped."""
    return gzip.open(path, "rb") if gzipped(path) else open(path, "rb")


def read_to_nul(f):
    out = bytearray()
    while (c := f.read(1)) not in (b"", b"\0"):
        out += c
    return bytes(out)


def skip_zeros(f):
    """Past zero bytes; False at the end of the file."""
    while chunk := f.read(1 << 16):
        rest = chunk.lstrip(b"\0")
        if rest:
            f.seek(-len(rest), os.SEEK_CUR)
            return True
    return False


def gzip_fields(path):
    """The extra field, name and comment of each gzip member's header in the
    file: a gzip reader skips them, and they are published with it. Zero
    padding between members is skipped, as a gzip reader skips it."""
    found = []
    with open(path, "rb") as f:
        while skip_zeros(f):
            head = f.read(10)
            if head[:2] != b"\x1f\x8b" or len(head) < 10:
                problem(f"{os.path.basename(path)}: data after its gzip stream that isn't gzip")
                break
            flags = head[3]
            if flags & 4:     # FEXTRA
                found.append(f.read(int.from_bytes(f.read(2), "little")))
            for bit in (8, 16):   # FNAME, FCOMMENT
                if flags & bit:
                    found.append(read_to_nul(f))
            if flags & 2:     # FHCRC
                f.read(2)
            d = zlib.decompressobj(-zlib.MAX_WBITS)
            # A MiB of output at a time, whatever the input expands to.
            while not d.eof and (chunk := d.unconsumed_tail or f.read(1 << 16)):
                d.decompress(chunk, 1 << 20)
            # Past the member's 8-byte trailer, to the next member, if any.
            f.seek(8 - len(d.unused_data), os.SEEK_CUR)
    return found


def check_tail(tar, stream, what):
    """Nothing but zero bytes after the tar's end-of-archive marker."""
    stream.seek(tar.offset)
    for chunk in iter(lambda: stream.read(1 << 20), b""):
        if chunk.strip(b"\0"):
            problem(f"{what}: data after the end of its tar archive, which nothing here reads")
            return


def check_globals(tar, what):
    if tar.pax_headers:
        problem(f"{what}: a global PAX header ({', '.join(sorted(tar.pax_headers))}): "
                "tar readers differ on which entries it changes")


def content_span(m):
    """(offset, size) of the member's content in the tar, as tarfile walks
    it, or None for a sparse file, whose content isn't in one piece."""
    if m.issparse():
        return None
    return m.offset_data, (m.size if m.isreg() or m.type not in tarfile.SUPPORTED_TYPES else 0)


def as_text(data):
    return re.sub(rb"[\x00-\x08\x0b-\x1f\x7f]+", b"\n", data).decode("utf-8", "backslashreplace")


def write_raw_headers(path, spans, end, out, what):
    """Every byte of the tar at path up to end but its files' content, as
    text, into out: each header block with its own fields, PAX and GNU
    long-name records, global headers. The padding after each file's content
    must be zeros. spans are content_span()s, in order."""
    if gzipped(path):
        for field in gzip_fields(path):
            out.write(as_text(field) + "\n")
    if None in spans:
        return    # a sparse file, refused already
    with open_stream(path) as stream:
        pos = 0
        for offset, size in spans + [(end, 0)]:
            if offset < pos:
                problem(f"{what}: entries that overlap")
                return
            out.write(as_text(stream.read(offset - pos)) + "\n")
            stream.seek(offset + size)
            pad = -size % tarfile.BLOCKSIZE
            if stream.read(pad).strip(b"\0"):
                problem(f"{what}: data in the padding after a file's content, which nothing here reads")
            pos = offset + size + pad


def header_line(m):
    """What a tar entry's header says besides its name and content."""
    fields = [f"type={m.type!r}", f"uname={m.uname!r}", f"gname={m.gname!r}"]
    if m.linkname:
        fields.append(f"link={m.linkname!r}")
    for key, value in sorted(m.pax_headers.items()):
        fields.append(f"pax {key}={value!r}")
    return f"{m.name!r}\t" + "\t".join(fields) + "\n"


def copy_member(tar, member, dest):
    src = tar.extractfile(member)
    with open(dest, "wb") as out:
        shutil.copyfileobj(src, out)
    os.chmod(dest, 0o755 if member.mode & 0o111 else 0o644)


def diff_id(blob):
    """The layer's SHA-256 as the image's configuration records it: of the
    tar, after any gzip."""
    h = hashlib.sha256()
    with open_stream(blob) as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def check_entry(m, rel, what, inside):
    """True if the entry may be read as tarfile reads it, having said why
    not otherwise."""
    if m.issparse():
        problem(f"{what}: {shown(m.name)} is a sparse file")
    elif rel is None:
        problem(f"{what}: a path outside {inside}: {shown(m.name)}")
    elif rel == "" and not m.isdir():
        problem(f"{what}: an entry with no name (type {m.type!r})")
    else:
        return True
    return False


def layer_path(dest, rel, seen, what):
    """True if the entry at rel may be unpacked, having said why not
    otherwise."""
    if rel in seen:
        problem(f"{what}: {shown(rel)} twice")
        return False
    seen.add(rel)
    if os.path.basename(rel).startswith(".wh."):
        problem(f"{what}: a whiteout, {shown(rel)}: an earlier layer's file stays in the image")
    elif through_link(dest, rel):
        problem(f"{what}: {shown(rel)} goes through a symlink")
    else:
        return True
    return False


def unpack_layer(blob, dest, first, headers, raw_headers):
    """One layer into dest. Returns (files, links)."""
    os.makedirs(dest)
    files = links = 0
    seen = set()
    spans = []
    what = os.path.basename(dest)
    with open_stream(blob) as stream, tarfile.open(fileobj=stream, mode="r:") as tar:
        for m in tar:
            headers.write(header_line(m))
            spans.append(content_span(m))
            rel = clean_name(m.name)
            if not check_entry(m, rel, what, "the layer") or rel == "" or not layer_path(dest, rel, seen, what):
                continue
            try:
                f, l = unpack_member(tar, m, dest, rel, seen, first)
            except OSError as e:
                problem(f"{what}: can't unpack {shown(rel)}: {e.strerror}")
                continue
            files += f
            links += l
        check_globals(tar, what)
        check_tail(tar, stream, what)
        end = tar.offset
    write_raw_headers(blob, spans, end, raw_headers, what)
    return files, links


def unpack_member(tar, m, dest, rel, seen, first):
    """One entry of a layer. Returns the (files, links) it added."""
    path = os.path.join(dest, rel)
    if m.isdir():
        os.makedirs(path, exist_ok=True)
        os.chmod(path, 0o755)
        return 0, 0
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if m.isreg():
        copy_member(tar, m, path)
        return 1, 0
    if m.issym():
        os.symlink(m.linkname, path)
        return 0, 1
    if m.islnk():
        target = clean_name(m.linkname)
        tpath = os.path.join(dest, target) if target else None
        if not tpath or target not in seen or not os.path.isfile(tpath) or os.path.islink(tpath):
            problem(f"{os.path.basename(dest)}: {shown(rel)} is a hard link to {shown(m.linkname)}, not an earlier file of this layer")
            return 0, 0
        shutil.copyfile(tpath, path)
        os.chmod(path, os.stat(tpath).st_mode & 0o777)
        return 1, 0
    if not (first and rel == "dev/null" and m.ischr()):
        problem(f"{os.path.basename(dest)}: {shown(rel)} is a device, fifo or socket")
    return 0, 0


def unpack_outer(image, raw, headers, raw_headers):
    """The tarball's own files, as files: its layers, configuration and
    manifests. Nothing else (a link here could point anywhere). Returns their
    names."""
    names = []
    spans = []
    with open_stream(image) as stream, tarfile.open(fileobj=stream, mode="r:") as tar:
        for m in tar:
            headers.write(header_line(m))
            spans.append(content_span(m))
            rel = clean_name(m.name)
            if not check_entry(m, rel, "the tarball", "it") or m.isdir():
                continue
            if not m.isreg():
                problem(f"{shown(rel)} in the tarball is not a plain file")
                continue
            if rel in names:
                problem(f"{shown(rel)} twice in the tarball")
                continue
            if through_link(raw, rel):
                problem(f"{shown(rel)} goes through a symlink")
                continue
            path = os.path.join(raw, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            copy_member(tar, m, path)
            names.append(rel)
        check_globals(tar, "the tarball")
        check_tail(tar, stream, "the tarball")
        end = tar.offset
    write_raw_headers(image, spans, end, raw_headers, "the tarball")
    return names


def read_manifest(raw, names):
    """(config, layers) of the tarball's one image, or None having said why."""
    try:
        with open(os.path.join(raw, "manifest.json"), encoding="utf-8") as f:
            manifest = json.load(f)
    except (OSError, ValueError) as e:
        problem(f"no readable manifest.json: {e}")
        return None
    if not isinstance(manifest, list) or len(manifest) != 1:
        problem("the tarball doesn't hold exactly one image")
        return None
    layers = manifest[0].get("Layers") or []
    config = manifest[0].get("Config")
    if not layers:
        problem("the image has no layers")
        return None
    for rel in [config] + layers:
        if not isinstance(rel, str) or clean_name(rel) not in names:
            problem(f"the manifest names {shown(rel)}, which isn't in the tarball")
            return None
    if len({clean_name(rel) for rel in layers}) != len(layers):
        problem("the manifest lists a layer twice")
    try:
        with open(os.path.join(raw, clean_name(config)), encoding="utf-8") as f:
            ids = json.load(f)["rootfs"]["diff_ids"]
    except (OSError, ValueError, KeyError, TypeError) as e:
        problem(f"the image's configuration has no layer list (rootfs.diff_ids): {e}")
        return None
    if len(ids) != len(layers):
        problem(f"the configuration names {len(ids)} layers, the manifest {len(layers)}")
        return None
    return config, layers, ids


@contextlib.contextmanager
def header_files(out, name):
    """headers/<name>.txt and headers/<name>.raw.txt, open to write."""
    def text(suffix):
        return open(os.path.join(out, "headers", name + suffix), "w", encoding="utf-8",
                    errors="backslashreplace")
    with text(".txt") as headers, text(".raw.txt") as raw_headers:
        yield headers, raw_headers


def main(argv):
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    image, out = argv
    raw = os.path.join(out, "raw")
    os.makedirs(raw)
    os.makedirs(os.path.join(out, "headers"))
    with header_files(out, "tarball") as (headers, raw_headers):
        names = unpack_outer(image, raw, headers, raw_headers)
    found = read_manifest(raw, names)
    if found is None:
        return 1
    config, layers, ids = found
    for n, (rel, want) in enumerate(zip(layers, ids)):
        if diff_id(os.path.join(raw, clean_name(rel))) != want:
            problem(f"layer{n} ({shown(rel)}) isn't the layer the configuration names")
    # Every other file of the tarball at its own path: two can't land on one.
    layer_names = {clean_name(rel) for rel in layers}
    for rel in names:
        if rel in layer_names:
            continue
        src = os.path.join(raw, rel)
        if os.path.getsize(src) > MAX_META:
            problem(f"{shown(rel)} is over 1 MiB, and isn't one of the image's layers")
            continue
        dst = os.path.join(out, "meta", rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copyfile(src, dst)
    with open(os.path.join(out, "layers.txt"), "w", encoding="utf-8") as idx:
        for n, rel in enumerate(layers):
            with header_files(out, f"layer{n}") as (headers, raw_headers):
                files, links = unpack_layer(os.path.join(raw, clean_name(rel)), os.path.join(out, f"layer{n}"),
                                            n == 0, headers, raw_headers)
            idx.write(f"layer{n} {files} {links} {rel}\n")
            print(f"layer{n}: {files} files, {links} symlinks")
    shutil.rmtree(raw)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

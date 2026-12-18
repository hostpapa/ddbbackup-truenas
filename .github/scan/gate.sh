#!/bin/bash
# The pre-publish gate (DDB-447). Everything bound for a public repository or
# release goes through here first, and any hit stops the publish. It runs on
# the build server before anything is pushed, and again in the store
# repository's workflows (on every change, and on each draft release before it
# is published).
#
#   gate.sh [--tree DIR --files LIST] [--deb FILE]
#           [--image FILE --image-packages LIST] [--sources DIR]
#           --gitleaks BIN [--denylist FILE] [--show]
#
#   --tree, --files  the repository files; LIST (files.txt) names every file
#                    allowed in the repository, and DIR must hold exactly those
#   --deb            a package to release: unpacked (data and DEBIAN) and
#                    given the same scans
#   --image          a container image to release, as `docker save` writes it
#                    (gzipped or not; DDB-457). Its first layer must be
#                    exactly AlmaLinux's packages (image_os_check.py, with
#                    LIST, the build's image-packages.txt): a file that is
#                    byte for byte a package's gets the scans with only the
#                    rules about us (custom_rules.py, os-text), every other
#                    one all of them but the exceptions image-generated.txt
#                    names. Every other layer gets what a package gets; the
#                    image's configuration and manifests, the tar headers
#                    and LIST are scanned as text.
#   --sources        the folder of source packages released with an image:
#                    exactly the ones image-packages.txt names, with that
#                    list and a SHA256SUMS of them all, each signed with one
#                    of AlmaLinux 8's keys (RPM-GPG-KEY-AlmaLinux-8). They
#                    are AlmaLinux's, republished unchanged, so the signature
#                    is checked instead of the content.
#   --gitleaks       the gitleaks binary (get-gitleaks.sh fetches the pinned one)
#   --denylist       extra words to stop on, kept out of the public repository
#                    (internal host names and the like)
#   --show           print what matched, with the real paths. Without it the
#                    output may end up in a public log (the store repository's
#                    workflows), so it is passed through custom_rules.py
#                    --redact: anything a rule matches, a path component or a
#                    name in a message, becomes [rule]
#
# Checks, each fatal:
#   1. The tree holds exactly the listed files: none extra or missing, no
#      links or special files, none over 1 MiB.
#   2. The package has no links, special files or git metadata.
#   3. Every ELF binary is stripped: no .symtab, no debug sections (DWARF,
#      MiniDebugInfo or stabs).
#   4. No spaces, colons or control characters in file names, and no
#      archives or compressed files (the scans below would see only packed
#      bytes). The one exception is a package's usr/local/<app>/webui.bz2,
#      the page TerraMaster's .sock mode needs: it is unpacked, may hold only
#      files and folders inside it, nothing a tar or bzip2 reader skips, and
#      no path twice; its files, and its tar headers as text, get every
#      check here.
#   5. gitleaks (its default rules) on a view of everything: text files as
#      they are, every other file as its strings, each under a neutral name
#      (f000001.txt) so none of gitleaks' default path exclusions applies,
#      and with inline gitleaks:allow markers ignored.
#   6. custom_rules.py on the same view and on the file names: key files by
#      name, private IPs, build paths, internal host names, email addresses,
#      private repository links, private key blocks, and the denylist.
set -euo pipefail
umask 077

HERE=$(cd "$(dirname "$0")" && pwd)
TREE='' FILES='' DEB='' IMAGE='' IMAGE_PACKAGES='' SOURCES='' GITLEAKS='' DENYLIST='' SHOW=''
ARGS=("$@")
usage() { sed -n '8,10p' "$0" >&2; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    --tree) TREE=${2:?}; shift 2 ;;
    --files) FILES=${2:?}; shift 2 ;;
    --deb) DEB=${2:?}; shift 2 ;;
    --image) IMAGE=${2:?}; shift 2 ;;
    --image-packages) IMAGE_PACKAGES=${2:?}; shift 2 ;;
    --sources) SOURCES=${2:?}; shift 2 ;;
    --gitleaks) GITLEAKS=${2:?}; shift 2 ;;
    --denylist) DENYLIST=${2:?}; shift 2 ;;
    --show) SHOW=--show; shift ;;
    *) echo "gate: unknown argument $1" >&2; usage ;;
  esac
done
[ -n "$TREE$DEB$IMAGE$SOURCES" ] || usage
[ -z "$TREE" ] || [ -n "$FILES" ] || { echo "gate: --tree needs --files" >&2; exit 2; }
[ -z "$IMAGE$SOURCES" ] || [ -n "$IMAGE_PACKAGES" ] ||
  { echo "gate: --image and --sources need --image-packages" >&2; exit 2; }
[ -n "$GITLEAKS" ] && [ -x "$GITLEAKS" ] || { echo "gate: --gitleaks <binary> is required" >&2; exit 2; }
NEED=(dpkg-deb readelf strings file python3 find sort comm sed)
# rpm reads the image's package database and checks the sources' signatures.
[ -z "$IMAGE$SOURCES" ] || NEED+=(rpm rpmkeys sha256sum)
for c in "${NEED[@]}"; do
  command -v "$c" >/dev/null || { echo "gate: $c not found" >&2; exit 2; }
done

# Without --show, run again with the output redacted (see --show above). The
# exit status is the gate's (pipefail).
if [ -z "$SHOW" ] && [ "${DDB_GATE_REDACTED:-}" != 1 ]; then
  DDB_GATE_REDACTED=1 bash "$0" "${ARGS[@]}" 2>&1 |
    python3 -I "$HERE/custom_rules.py" --redact ${DENYLIST:+--denylist "$DENYLIST"}
  exit
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/gate.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
# rpm built with Sequoia (Ubuntu 26.04's rpm 6, say) refuses AlmaLinux 8's
# older key: its self-signatures use SHA-1. Here, and only for rpm, SHA-1 is
# accepted in key self-signatures, so that key imports; package signatures
# still need a collision-resistant hash. The keys themselves are pinned
# (RPM-GPG-KEY-AlmaLinux-8, with their fingerprints in publish/README.md).
# Other rpm builds ignore the setting.
printf '[hash_algorithms]\nsha1.second_preimage_resistance = "always"\n' > "$WORK/rpm-sequoia.toml"
export RPM_SEQUOIA_CRYPTO_POLICY="$WORK/rpm-sequoia.toml"
PROBLEMS=0
problem() { echo "FAIL: $*"; PROBLEMS=$((PROBLEMS + 1)); }
# A path to print: spaces, colons and control characters become "?". The
# redaction (see --show) works a path at a time, and a path in the output
# ends at a space or a colon, so a key file's name could otherwise be masked
# only in part.
shown() { printf '%s' "${1//[[:space:][:cntrl:]:]/?}"; }
title() { echo; echo "== $*"; }

# Files under $1 other than directories, relative, without .git, each ended
# by a NUL: a name may hold a newline, and each must reach shown() whole.
list_files() { (cd "$1" && find . -path ./.git -prune -o ! -type d -print0 | sed -z 's|^\./||' | LC_ALL=C sort -z); }
# list_into <file> <what> <command...>: the command's output in <file>. A
# command that fails is a problem: the files it didn't list would go
# unchecked. (A loop reading "< <(command)" never sees its exit status.)
list_into() {
  local out=$1 what=$2
  shift 2
  "$@" > "$out" || problem "could not list $what (exit $?)"
}
# each_file <message> <command...>: problem "<message>: <name>" for each
# NUL-ended name the command prints, with a leading ./ or $STRIP removed.
STRIP="$WORK/deb/"
each_file() {
  local msg=$1 f
  shift
  list_into "$WORK/names" "the files for \"$msg\"" "$@"
  while IFS= read -r -d '' f; do
    f=${f#./}
    problem "$msg: $(shown "${f#"$STRIP"}")"
  done < "$WORK/names"
}
# The tree's files, without its .git, that match the find tests in "$@".
tree_find() { (cd "$TREE" && find . -path ./.git -prune -o "$@" -print0); }

# The scan view: each file of $1 as $VIEW/f<n>.txt, text as it is and
# anything else as its strings, and a line in $INDEX mapping it back to
# "$2/<path>". Folders get a line too, so their names are checked (their
# content is an empty file). With $4, an image's operating system layer (see
# --image): $4 is image_os_check.py's classes.tsv. A file it calls "package"
# is an AlmaLinux package's own, byte for byte: its kind is os-text or
# os-strings (and its folders' too), and an archive among them is no problem.
# Any other gets every rule but the ones its class line names. The neutral names keep gitleaks' default path exclusions (any
# path containing gitleaks.toml, pictures, node_modules/, ...) from skipping a
# file, and no two files can share one. With $3 = checkout, a root .git (the
# checkout's own) is left out; a package's files are all scanned.
VIEW="$WORK/view"
INDEX="$WORK/index.tsv"
NVIEW=0
mkdir -p "$VIEW"
: > "$INDEX"
# Archive and compressed file types, as file(1) names them.
PACKED='^(application/(gzip|zlib|zstd|zip|x-(gzip|bzip2|xz|lzma|lzip|lz4|compress|zstd|tar|cpio|archive|7z-compressed|rar|rpm|iso9660-image|squashfs)|vnd\.rar|java-archive|vnd\.debian\.binary-package|vnd\.ms-cab-compressed|pdf|epub\+zip|vnd\.openxmlformats-.*|vnd\.oasis\.opendocument\..*)|font/woff2?)$'
# Files under $1 for the view, each ended by a NUL; with $2 = checkout,
# without its root .git.
view_files() {
  (cd "$1" && if [ "$2" = checkout ]; then find . -path ./.git -prune -o -type f -print0; else find . -type f -print0; fi)
}
# Folders under $1 for the view, each ended by a NUL; with $2 = checkout,
# without its root .git.
view_dirs() {
  (cd "$1" && if [ "$2" = checkout ]; then find . -path ./.git -prune -o -mindepth 1 -type d -print0; else find . -mindepth 1 -type d -print0; fi)
}
: > "$VIEW/empty.txt"
make_view() {
  local src=$1 area=$2 what=$3 classes=${4:-} p kind out mime prefix dirprefix='' line
  local -A cls=()
  if [ -n "$classes" ]; then
    while IFS=$'\t' read -r p kind line; do
      if [ "$kind" = package ]; then
        cls[$p]=os-
      elif [ -n "$line" ]; then
        cls[$p]="x=${line//,/+}:"
      fi
    done < "$classes"
    dirprefix=os-
  fi
  list_into "$WORK/view-files" "the files of $area" view_files "$src" "$what"
  while IFS= read -r -d '' p; do
    p=${p#./}
    case "$p" in
      *[[:space:][:cntrl:]:]*) problem "space, colon or control character in a file name: $area/$(shown "$p")"; continue ;;
    esac
    prefix=${cls[$p]:-}
    NVIEW=$((NVIEW + 1))
    out=$(printf 'f%06d.txt' "$NVIEW")
    # Empty files count as text (file(1) calls them binary).
    if [ ! -s "$src/$p" ]; then
      kind=text; : > "$VIEW/$out"
    else
      mime=$(file -b --mime "$src/$p")      # "<type>; charset=<encoding>"
      [ "$prefix" = os- ] || [[ ! ${mime%%;*} =~ $PACKED ]] || problem "archive or compressed file, not scannable: $area/$p"
      case "${mime##*charset=}" in
        us-ascii|utf-8) kind=text; cp "$src/$p" "$VIEW/$out" ;;
        # Strings of 4 or more (8-bit, then UTF-16LE): custom_rules.py
        # refuses shorter denylist entries.
        *) kind='strings'; { strings -a -n 4 "$src/$p"; strings -a -n 4 -e l "$src/$p"; } > "$VIEW/$out" ;;
      esac
    fi
    printf '%s\t%s\t%s\n' "$out" "$prefix$kind" "$area/$p" >> "$INDEX"
  done < "$WORK/view-files"
  list_into "$WORK/view-dirs" "the folders of $area" view_dirs "$src" "$what"
  while IFS= read -r -d '' p; do
    p=${p#./}
    case "$p" in
      *[[:space:][:cntrl:]:]*) problem "space, colon or control character in a folder name: $area/$(shown "$p")"; continue ;;
    esac
    printf '%s\t%s\t%s\n' empty.txt "${dirprefix}text" "$area/$p" >> "$INDEX"
  done < "$WORK/view-dirs"
}

if [ -n "$TREE" ]; then
  title "Repository files: $TREE"
  grep -v -E '^[[:space:]]*(#|$)' "$FILES" | awk '{print $1}' | tr '\n' '\0' | LC_ALL=C sort -z > "$WORK/want"
  list_files "$TREE" > "$WORK/have"
  each_file "not in $(basename "$FILES")" env LC_ALL=C comm -z -13 "$WORK/want" "$WORK/have"
  each_file "missing" env LC_ALL=C comm -z -23 "$WORK/want" "$WORK/have"
  each_file "link or special file" tree_find ! -type d ! -type f
  each_file "over 1 MiB" tree_find -type f -size +1024k
  echo "$(tr -cd '\0' < "$WORK/have" | wc -c) files"
  make_view "$TREE" repo checkout
fi

# check_package <dir> <what>: what a package or an image layer of ours must
# not hold: links or special files, git metadata, and unstripped binaries.
check_package() {
  local dir=$1 what=$2 n=0 f sections secs
  each_file "link or special file in $what" find "$dir" ! -type d ! -type f -print0
  each_file "git metadata in $what" find "$dir" -name .git -print0
  list_into "$WORK/deb-files" "the files of $what" find "$dir" -type f -print0
  while IFS= read -r -d '' f; do
    [ "$(head -c 4 "$f" | od -An -tx1 | tr -d ' \n')" = 7f454c46 ] || continue
    n=$((n + 1))
    # readelf on its own: a binary it can't read must not pass as stripped.
    if ! sections=$(readelf -S -W "$f" 2>&1); then
      problem "could not read the sections of $(shown "${f#"$STRIP"}")"
      continue
    fi
    # .gnu_debugdata is MiniDebugInfo (an xz-packed symbol table), .stab and
    # .stabstr old-style debug info. .gnu_debuglink only names a debug file.
    secs=$(grep -o -E '\.(symtab|gnu_debugdata|stab(str)?|z?debug_[a-z_.]+)' <<< "$sections" | LC_ALL=C sort -u | tr '\n' ' ' || true)
    [ -z "$secs" ] || problem "not stripped: $(shown "${f#"$STRIP"}") ($secs)"
  done < "$WORK/deb-files"
  echo "$(find "$dir" -type f -printf . | wc -c) files, $n ELF"
}

# unpack_webui <unpacked package>: TerraMaster's .sock mode needs the app's
# page as usr/local/<app>/webui.bz2, a bzip2 tar (TOS 7 guide 8.3.2.2,
# DDB-447). It is the one archive a package may hold. webui_unpack.py unpacks
# each one into webui.bz2.d in its place, so its files get the package's
# checks and scans, and writes webui.bz2.headers.txt beside it: every byte
# of the tar but its files' content, scanned too. It refuses one with
# anything a tar or bzip2 reader would skip (data after the end, a path
# twice), with anything but files and folders inside it, or with a
# webui.bz2.d or webui.bz2.headers.txt of the package's own beside it, which
# its unpacked copy would replace before the scan. A webui.bz2
# that isn't bzip2, or that is refused, stays as it is, and check 4 refuses
# it too; so does a webui.bz2 anywhere else.
unpack_webui() {
  local dir=$1 a name
  # Through a link, the page found and unpacked would be outside the
  # package: none on the way to usr/local (check 2 refuses the link). find
  # follows no link below where it starts, and -type f takes no link.
  [ -d "$dir/usr/local" ] && [ ! -L "$dir/usr" ] && [ ! -L "$dir/usr/local" ] || return 0
  list_into "$WORK/webui" "the webui.bz2 archives" find "$dir/usr/local" -mindepth 2 -maxdepth 2 -type f -name webui.bz2 -print0
  while IFS= read -r -d '' a; do
    name=$(shown "${a#"$STRIP"}")
    if [ "$(file -b --mime-type "$a")" != application/x-bzip2 ]; then
      problem "not bzip2: $name"
      continue
    fi
    if ! python3 -I "$HERE/webui_unpack.py" "$a" "$a.d" "$a.headers.txt" "$name"; then
      problem "$name can't be checked as it is (above)"
      continue
    fi
    rm -f "$a"
  done < "$WORK/webui"
}

if [ -n "$DEB" ]; then
  title "Package: $DEB"
  mkdir -p "$WORK/deb/DEBIAN"
  dpkg-deb -x "$DEB" "$WORK/deb"
  dpkg-deb -e "$DEB" "$WORK/deb/DEBIAN"
  unpack_webui "$WORK/deb"
  check_package "$WORK/deb" "the package"
  make_view "$WORK/deb" deb package
fi

# os_query <layer>: the layer's packages and their files, from its rpm
# database, into $WORK/os-packages.tsv and $WORK/os-files.tsv (see
# image_os_check.py). Read in place, with no chroot and nothing of the
# image's run; AlmaLinux 8's database is Berkeley DB, which rpm 4.16 and
# later read only read-only (bdb_ro).
os_query() {
  local db=$1/var/lib/rpm
  local -a rpm=(rpm --dbpath "$db" --define '_db_backend bdb_ro' -qa --qf)
  [ -f "$db/Packages" ] && [ ! -L "$db/Packages" ] || { echo "no rpm database in the first layer"; return 1; }
  # As build_truenas.sh lists them; in [...] a package's own tags need "=".
  "${rpm[@]}" '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\t%{SOURCERPM}\n' > "$WORK/os-packages.tsv" &&
    "${rpm[@]}" '[%{=NAME}-%{=VERSION}-%{=RELEASE}.%{=ARCH}\t%{=FILEDIGESTALGO}\t%{FILENAMES}\t%{FILEDIGESTS}\t%{FILESIZES}\t%{FILEMODES:octal}\t%{FILELINKTOS}\t%{FILEFLAGS:fflags}\t%{FILESTATES}\n]' > "$WORK/os-files.tsv"
}

if [ -n "$IMAGE" ]; then
  title "Image: $IMAGE"
  python3 -I "$HERE/image_unpack.py" "$IMAGE" "$WORK/image" || problem "the image can't be checked as it is (above)"
  STRIP="$WORK/image/"
  if [ -d "$WORK/image/layer0" ]; then
    title "Image: the first layer, AlmaLinux's packages"
    : > "$WORK/os-classes.tsv"
    if os_query "$WORK/image/layer0"; then
      python3 -I "$HERE/image_os_check.py" "$WORK/image/layer0" "$WORK/os-files.tsv" "$WORK/os-packages.tsv" \
        "$IMAGE_PACKAGES" "$HERE/image-generated.txt" "$WORK/os-classes.tsv" ||
        problem "the first layer isn't exactly AlmaLinux's packages (above)"
    else
      problem "could not read the first layer's rpm database"
    fi
    # Without classes (the check failed before writing them), every file
    # gets every rule.
    make_view "$WORK/image/layer0" image/layer0 package "$WORK/os-classes.tsv"
  else
    problem "the image has no first layer to check"
  fi
  for d in "$WORK"/image/layer*; do
    [ -d "$d" ] && [ "$d" != "$WORK/image/layer0" ] || continue
    title "Image: ${d##*/}"
    check_package "$d" "image ${d##*/}"
    make_view "$d" "image/${d##*/}" package
  done
  [ ! -d "$WORK/image/meta" ] || make_view "$WORK/image/meta" image/meta package
  [ ! -d "$WORK/image/headers" ] || make_view "$WORK/image/headers" image/headers package
fi

# The package list is published too (with the sources).
if [ -n "$IMAGE_PACKAGES" ]; then
  mkdir -p "$WORK/lists"
  cp "$IMAGE_PACKAGES" "$WORK/lists/image-packages.txt"
  make_view "$WORK/lists" lists package
fi

# The source packages released with an image: see --sources.
if [ -n "$SOURCES" ]; then
  title "Source packages: $SOURCES"
  grep -v '^#' "$IMAGE_PACKAGES" | awk '$2 ~ /\.src\.rpm$/ {print $2}' | LC_ALL=C sort -u > "$WORK/src-want"
  { cat "$WORK/src-want"; printf '%s\n' SHA256SUMS image-packages.txt; } | LC_ALL=C sort > "$WORK/src-files"
  STRIP="$SOURCES/"
  each_file "not a plain file in the sources" find "$SOURCES" -mindepth 1 ! -type f -print0
  list_into "$WORK/src-have" "the source packages" find "$SOURCES" -mindepth 1 -maxdepth 1 -type f -printf '%f\n'
  LC_ALL=C sort -o "$WORK/src-have" "$WORK/src-have"
  [ -s "$WORK/src-want" ] || problem "image-packages.txt names no source packages"
  # Into files, not through a pipe: grep -q would stop reading early, and
  # pipefail would then count comm's SIGPIPE as no match.
  LC_ALL=C comm -13 "$WORK/src-files" "$WORK/src-have" > "$WORK/src-extra"
  LC_ALL=C comm -23 "$WORK/src-files" "$WORK/src-have" > "$WORK/src-missing"
  while IFS= read -r f; do echo "FAIL: not one of the image's sources: $(shown "$f")"; done < "$WORK/src-extra"
  [ ! -s "$WORK/src-extra" ] || problem "files that aren't the image's sources (above)"
  while IFS= read -r f; do echo "FAIL: missing from the sources: $(shown "$f")"; done < "$WORK/src-missing"
  [ ! -s "$WORK/src-missing" ] || problem "sources missing (above)"
  cmp -s "$SOURCES/image-packages.txt" "$IMAGE_PACKAGES" ||
    problem "the sources' image-packages.txt isn't the image's"
  if [ -f "$SOURCES/SHA256SUMS" ]; then
    # Only "<SHA-256>  <name>" lines: sha256sum -c skips anything else, so a
    # comment in place of a line would leave a file unchecked.
    ! grep -q -v -E '^[0-9a-f]{64} [ *][A-Za-z0-9][A-Za-z0-9._+-]*$' "$SOURCES/SHA256SUMS" ||
      problem "SHA256SUMS has a line that isn't a SHA-256 and a file name"
    awk '{print $2}' "$SOURCES/SHA256SUMS" | sed 's/^\*//' | LC_ALL=C sort > "$WORK/src-summed"
    grep -v -x SHA256SUMS "$WORK/src-files" | cmp -s - "$WORK/src-summed" ||
      problem "SHA256SUMS doesn't list exactly the sources and image-packages.txt"
    (cd "$SOURCES" && sha256sum --quiet -c SHA256SUMS) || problem "a source doesn't match SHA256SUMS (above)"
  fi
  # A key database of their own, with only AlmaLinux 8's keys (in the rpm
  # database, which later rpm doesn't default to). rpmkeys -K passes an
  # unsigned package as "digests OK", so each must say its signature is OK
  # too. And each is the package its name says: a source package (no source
  # package of its own) of that name, version and release, from its header.
  mkdir "$WORK/keys"
  KEYS=(--dbpath "$WORK/keys" --define '_keyring rpmdb')
  if rpmkeys "${KEYS[@]}" --import "$HERE/RPM-GPG-KEY-AlmaLinux-8"; then
    n=0
    while IFS= read -r f; do
      [ -f "$SOURCES/$f" ] || continue
      out=$(cd "$SOURCES" && rpmkeys "${KEYS[@]}" -K -- "$f" 2>&1) || true
      id=$(rpm "${KEYS[@]}" -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.src.rpm %{SOURCERPM}' -- "$SOURCES/$f" 2> /dev/null) || id=''
      if [ "$out" != "$f: digests signatures OK" ]; then
        problem "not signed with AlmaLinux 8's keys: $(shown "$f")"
      elif [ "$id" != "$f (none)" ]; then
        problem "not the source package its name says: $(shown "$f")"
      else
        n=$((n + 1))
      fi
    done < "$WORK/src-want"
    echo "$n source packages, signatures verified"
  else
    problem "could not import AlmaLinux 8's keys"
  fi
fi

title "gitleaks"
# Run inside the view, so the only paths its exclusions see are the neutral
# names, and with inline gitleaks:allow markers ignored, so a file can't
# exempt its own secrets. Its findings are printed with the real paths,
# redacted.
if ! (cd "$VIEW" && "$GITLEAKS" dir --config "$HERE/gitleaks-config.toml" --no-banner --redact \
        --ignore-gitleaks-allow --exit-code 1 --report-format json --report-path "$WORK/gitleaks.json" .); then
  if [ -s "$WORK/gitleaks.json" ]; then
    python3 -I - "$INDEX" "$WORK/gitleaks.json" <<'PY' || true
import json, os, sys
index = {}
for row in open(sys.argv[1], encoding="utf-8"):
    name, kind, real = row.rstrip("\n").split("\t", 2)
    index[name] = real + (" (strings)" if kind == "strings" else "")
for f in json.load(open(sys.argv[2])):
    name = os.path.basename(f["File"])
    print(f'{index.get(name, name)}:{f["StartLine"]}: gitleaks {f["RuleID"]}')
PY
  fi
  problem "gitleaks found something (above)"
fi

title "Custom rules"
if ! python3 -I "$HERE/custom_rules.py" $SHOW ${DENYLIST:+--denylist "$DENYLIST"} --index "$INDEX" "$VIEW"; then
  problem "custom rules hit (above)"
fi

echo
if [ "$PROBLEMS" -gt 0 ]; then
  echo "GATE FAILED: $PROBLEMS problem(s). Nothing may be published."
  exit 1
fi
echo "GATE PASSED"

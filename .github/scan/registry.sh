# The store repository's .github/scan/registry.sh (DDB-457), which its
# release workflow sources: reads of ghcr.io that tell "no such tag" from
# "couldn't read", and the move of :latest. Needs IMAGE
# (ghcr.io/hostpapa/ddbbackup-truenas), RUNNER_TEMP, GH_REPO and GH_TOKEN
# (for gh), and skopeo logged in to ghcr.io.

# image_id <tarball>: the image's ID, its configuration's digest without
# "sha256:", which the tarball's manifest names (blobs/sha256/<id>, or
# <id>.json from older Docker) and the registry's manifest names too.
image_id() {
  tar -xzOf "$1" manifest.json | python3 -I -c '
import json, re, sys
m = json.load(sys.stdin)
assert len(m) == 1, "not one image"
h = re.fullmatch(r"(?:blobs/sha256/)?([0-9a-f]{64})(?:\.json)?", m[0]["Config"])
assert h, "unexpected Config " + m[0]["Config"]
print(h.group(1))'
}

# config_at <tag> [skopeo option...]: sets CONFIG to the configuration
# digest of $IMAGE:<tag>, or to "" when the registry answers that there is
# no such tag (or no such package yet). Any other failure (the network, a
# timeout, a refusal) is tried again, then ends the step: a tag that couldn't
# be read must never be taken for one that isn't there. With NO_PACKAGE_YET
# set (no release has been published), "denied" counts as no package too:
# ghcr.io may answer that for a package that doesn't exist. A token that can
# push can read, so it can't hide a tag that is there; and whatever is pushed
# is read back and compared, which a refusal fails.
config_at() {
  local tag=$1 try
  shift
  for try in 1 2 3; do
    if skopeo inspect --raw "$@" "docker://$IMAGE:$tag" > "$RUNNER_TEMP/manifest.json" 2> "$RUNNER_TEMP/inspect.err"; then
      CONFIG=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["config"]["digest"])' \
                 "$RUNNER_TEMP/manifest.json") || { echo "$IMAGE:$tag isn't one image's manifest"; exit 1; }
      return 0
    fi
    if grep -q -i -E 'manifest unknown|name unknown' "$RUNNER_TEMP/inspect.err" ||
       { [ -n "${NO_PACKAGE_YET:-}" ] && grep -q -i 'denied' "$RUNNER_TEMP/inspect.err"; }; then
      CONFIG=''
      return 0
    fi
    cat "$RUNNER_TEMP/inspect.err"
    [ "$try" = 3 ] || sleep 15
  done
  echo "Couldn't read $IMAGE:$tag from the registry."
  exit 1
}

# newest_release: the newest published release's version, or nothing.
newest_release() {
  gh release list --exclude-drafts --limit 1000 --json tagName \
    --jq '.[].tagName | select(test("^v[0-9]+\\.[0-9]+\\.[0-9]+$")) | ltrimstr("v")' | sort -V | tail -n 1
}

# move_latest <ver> <image id>: $IMAGE:latest to v<ver>'s image, once
# $IMAGE:<ver> is checked to be that image, and only if v<ver> is the newest
# published release: :latest never goes back to an older version. A release
# just published may take a moment to be listed, so an older newest is
# waited for; a newer one stops it at once.
move_latest() {
  local ver=$1 id=$2 newest try
  for try in 1 2 3 4 5 6; do
    newest=$(newest_release)
    [ "$newest" != "$ver" ] || break
    if [ -n "$newest" ] && [ "$(printf '%s\n' "$ver" "$newest" | sort -V | tail -n 1)" = "$newest" ]; then
      echo "v$ver isn't the newest published release (v$newest): :latest stays where it is."
      exit 1
    fi
    if [ "$try" = 6 ]; then
      echo "v$ver isn't listed as published yet: run this workflow by hand on main to move :latest."
      exit 1
    fi
    sleep 10
  done
  config_at "$ver"
  [ "$CONFIG" = "sha256:$id" ] || { echo "$IMAGE:$ver isn't v$ver's image (${CONFIG:-no such tag})"; exit 1; }
  config_at latest
  if [ "$CONFIG" = "sha256:$id" ]; then
    echo "$IMAGE:latest is already v$ver's image"
    return 0
  fi
  skopeo copy --preserve-digests "docker://$IMAGE:$ver" "docker://$IMAGE:latest"
  config_at latest
  [ "$CONFIG" = "sha256:$id" ] || { echo "$IMAGE:latest isn't v$ver's image after the copy (${CONFIG:-no such tag})"; exit 1; }
  echo "$IMAGE:latest is v$ver's image (sha256:$id)"
}

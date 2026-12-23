#!/bin/sh
set -u
cd_dir=$(dirname "$(realpath "$0")")
dir=$(realpath -m "${1:-$cd_dir/appimages}")
[ $# -gt 0 ] && shift
channels=${*:-stable ptb canary development}
builds="$cd_dir/builds"
mkdir -p "$dir" "$builds"
failed=
case $(uname -s) in
  MINGW* | MSYS*) os=win ;;
  *) os=linux ;;
esac
arch=x64

build_of_sha() {
  python3 -c 'import json, sys
try:
    index = json.load(open(sys.argv[1]))
except OSError:
    index = {}
print(next((k for k, v in index.items() if sys.argv[2] in (v.get("package_sha256"), v.get("appimage_sha256"))), ""))' "$builds/index.json" "$1"
}

latest_of() {
  channel=$1
  manifest=$(curl -fsS "https://discord.com/api/updates/distributions/phoenix/manifests/latest?channel=$channel&platform=$os&arch=$arch") || return 1
  info=$(printf '%s' "$manifest" | python3 -c 'import json, sys
full = json.load(sys.stdin)["full"]
print(full["url"], full["package_sha256"], ".".join(map(str, full["host_version"])))') || return 1
  set -- $info
  url=$1 sha=$2 host=$3
  case $url in https://"$channel".dl2.discordapp.net/distro/phoenix/*) ;; *) echo "$channel: unexpected url $url"; return 1 ;; esac
  echo "$channel: $host $sha"

  if [ -z "$(build_of_sha "$sha")" ]; then
    work="$dir/$channel"
    rm -rf "$work"
    mkdir -p "$work/files"
    curl -fL --proto =https -o "$work/full.distro" "$url" || return 1
    got=$(sha256sum "$work/full.distro" | cut -d ' ' -f 1)
    [ "$got" = "$sha" ] || { echo "$channel: bad SHA-256 $got"; return 1; }
    brotli -dc "$work/full.distro" | tar -x -C "$work/files" --strip-components=1 files || return 1
    rm -f "$work/full.distro"
    CHANNEL=$channel HOST_VERSION=$host PACKAGE_SHA256=$sha APPIMAGE_NAME="$channel-$host" \
      "$cd_dir/extract.sh" "$work/files" "$builds" || return 1
    rm -rf "$work"
  else
    echo "$channel: already extracted"
  fi

  build=$(build_of_sha "$sha")
  [ -n "$build" ] || { echo "$channel: extraction did not add $sha to builds/index.json"; return 1; }
  target="$builds/latest-$channel-$os-$arch"
  mkdir -p "$target"
  cp "$builds/$build"/*.json "$target/"
  echo "$channel: $build"
}

for channel in $channels; do
  latest_of "$channel" || { echo "$channel: failed"; failed="$failed $channel"; }
done
[ -z "$failed" ] || { echo "failed channels:$failed"; exit 1; }

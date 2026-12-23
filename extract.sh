#!/bin/sh
set -eu
cd_dir=$(dirname "$(realpath "$0")")
[ $# -ge 1 ] || { echo "usage: $0 Discord.AppImage|unpacked-dir [output dir]"; exit 1; }
app=$(realpath "$1")
out=$(realpath -m "${2:-$cd_dir/builds}")
mkdir -p "$out"
case $(uname -s) in
  MINGW* | MSYS*)
    export APPIMAGE_NAME="${APPIMAGE_NAME:-$(basename "$app")}"
    export PHOENIX_CHANNEL="${CHANNEL:-}" PHOENIX_HOST_VERSION="${HOST_VERSION:-}"
    exec cargo run --release --locked --manifest-path "$cd_dir/Cargo.toml" -- "$app" "$out"
    ;;
esac
docker build --network host -q -t phoenix-extractor "$cd_dir" >/dev/null
docker run --rm --init --network none --shm-size 1g \
  -e APPIMAGE_NAME="${APPIMAGE_NAME:-$(basename "$app")}" \
  -e PHOENIX_CHANNEL="${CHANNEL:-}" -e PHOENIX_HOST_VERSION="${HOST_VERSION:-}" \
  -e PACKAGE_SHA256="${PACKAGE_SHA256:-}" \
  -v "$app":/input.AppImage:ro -v "$out":/builds phoenix-extractor /input.AppImage /builds

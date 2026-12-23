# phoenix-extractor

> [!NOTE]
> The project only supports Linux and Windows x64 builds yet. Feel free to make a PR to add macos, ios and android support. You can also contribute by adding multiple arch support

Reads the constants and network fingerprints of a Discord Phoenix binaries. Phoenix runs unmodified, headless, in a container without network, against a fake Discord backend.

```bash
./extract.sh Discord.AppImage|unpacked-dir [output dir]
```

To download the newest x64 build (Windows on Windows, else Linux) of each Discord channel (stable, ptb, canary, development) from Discord's own update manifest and extract the ones not done yet (needs `brotli`):

```bash
./latest.sh [download dir] [channel...]
```

`builds/latest-<channel>-<os>-<arch>/` (for example `latest-stable-linux-x64`) holds a copy of the newest build of each channel. A channel that did not change is skipped, and a failing channel does not stop the others (i should find a way to warn the CI). The GitHub action `.github/workflows/latest.yml` runs it every hours and commits the channels that changed.

Results go to `builds/<build>/`: `all.json` holds everything, the other files hold one part each. `builds/index.json` lists every build.

Needs Docker only on Linux. Windows builds need Rust and only run in GitHub Actions, with a new runner for each channel: the hosts file, trusted certificates, firewall and browser stay changed.

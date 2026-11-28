#!/bin/sh
# Installs bughunt: downloads the release for this machine, checks its SHA-256, and puts it on PATH.
#   curl -fsSL https://raw.githubusercontent.com/sundarshahi/bughunt/main/install.sh | sh
# Pick a version with BUGHUNT_VERSION=v0.2.0, a folder with BUGHUNT_BIN_DIR=/some/bin.
set -eu

# Everything is inside a function that is called on the last line, so a download of this
# script that was cut short runs nothing at all.
main() {
  repo="${BUGHUNT_REPO:-sundarshahi/bughunt}"
  version="${BUGHUNT_VERSION:-latest}"
  bin_dir="${BUGHUNT_BIN_DIR:-$HOME/.local/bin}"

  case "$(uname -s)" in
    Darwin) os=apple-darwin ;;
    Linux) os=unknown-linux-musl ;;
    *) echo "bughunt runs on macOS and Linux (WSL 2 works)." >&2; exit 1 ;;
  esac
  case "$(uname -m)" in
    x86_64 | amd64) arch=x86_64 ;;
    arm64 | aarch64) arch=aarch64 ;;
    *) echo "bughunt has no release for this CPU ($(uname -m)). Build it with: cargo install --git https://github.com/$repo" >&2; exit 1 ;;
  esac

  file="bughunt-$arch-$os.tar.gz"
  if [ "$version" = latest ]; then
    base="https://github.com/$repo/releases/latest/download"
  else
    base="https://github.com/$repo/releases/download/$version"
  fi
  base="${BUGHUNT_BASE_URL:-$base}" # a mirror, or a local folder for testing

  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT INT TERM

  echo "Downloading ${file}..."
  curl -fsSL "$base/$file" -o "$tmp/$file"
  curl -fsSL "$base/$file.sha256" -o "$tmp/$file.sha256"
  # Compare the two hashes ourselves: the checksum file must not get to say which file is checked.
  want=$(cut -d' ' -f1 "$tmp/$file.sha256")
  if command -v shasum >/dev/null 2>&1; then
    have=$(shasum -a 256 "$tmp/$file" | cut -d' ' -f1)
  else
    have=$(sha256sum "$tmp/$file" | cut -d' ' -f1)
  fi
  if [ ${#want} -ne 64 ] || [ "$want" != "$have" ]; then
    echo "The download's checksum doesn't match. Nothing was installed." >&2
    exit 1
  fi

  mkdir "$tmp/unpacked"
  tar -xzf "$tmp/$file" -C "$tmp/unpacked" bughunt
  mkdir -p "$bin_dir"
  mv "$tmp/unpacked/bughunt" "$bin_dir/bughunt"
  chmod 755 "$bin_dir/bughunt"

  echo "Installed $("$bin_dir/bughunt" --version) to $bin_dir/bughunt"
  case ":$PATH:" in
    *":$bin_dir:"*) ;;
    *) echo "Add it to your PATH:  export PATH=\"$bin_dir:\$PATH\"" ;;
  esac
  echo "Next: bughunt doctor"
}

main "$@"

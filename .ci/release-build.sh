#!/usr/bin/env bash
# The files of a cmlp release, made by the release run (`ccid release build`; the tests ran on the commit):
#   cmlp-v<version>-x86_64-unknown-linux-musl   the mail plan tool as one static executable (musl, linked by the toolchain's own rust-lld)
#   cmlp-drift-, cmlp-http-apply-v<version>-x86_64-unknown-linux-musl  the job programs, the same way
#   cmlp-tools-v<version>.tar.gz               the earlier scripts (cmlp-drift, cmlp-http-apply), under bin/
# The version and the output directory come from the release run; promotion adds SHA256SUMS.
set -euo pipefail
: "${CCID_RELEASE_DIR:?run by ccid release build}"
: "${CCID_RELEASE_VERSION:?run by ccid release build}"
target=x86_64-unknown-linux-musl
root=$(git rev-parse --show-toplevel)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git -C "$root" archive HEAD | tar -x -C "$work"
epoch=$(git -C "$root" log -1 --format=%ct HEAD)
cd "$work"
export CARGO_TARGET_DIR="$work/target"

sysroot=$(rustc --print sysroot)
host=$(rustc -vV | sed -n 's/^host: //p')
cargo_home=${CARGO_HOME:-$HOME/.cargo}
# Build paths end up in panic messages and C objects: map every local prefix to a neutral one, so the binary names no machine.
remap=(--remap-path-prefix="$work=/src" --remap-path-prefix="$sysroot=/rustc")
for src in "$cargo_home"/registry/src/*/ "$cargo_home"/git/checkouts/; do
  [ -d "$src" ] && remap+=(--remap-path-prefix="${src%/}=/cargo")
done
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$sysroot/lib/rustlib/$host/bin/rust-lld"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C linker-flavor=ld.lld -C target-feature=+crt-static -C strip=symbols ${remap[*]}"
# The TLS library of the job programs compiles C and assembly, for which the build uses the machine's C compiler.
export CC_x86_64_unknown_linux_musl="${CC_x86_64_unknown_linux_musl:-cc}"
export CFLAGS_x86_64_unknown_linux_musl="-ffile-prefix-map=$work=/src -ffile-prefix-map=${cargo_home}=/cargo"
cargo build --locked --release --target "$target" --bins

for program in cmlp cmlp-drift cmlp-http-apply; do
  asset="$CCID_RELEASE_DIR/$program-v${CCID_RELEASE_VERSION}-$target"
  install -m 0755 "$CARGO_TARGET_DIR/$target/release/$program" "$asset"
  kind=$(file -b "$asset")
  grep -q 'static' <<< "$kind" || { echo "$program is not statically linked: $kind" >&2; exit 1; }
  if grep -a -q -E "$work|$cargo_home|$sysroot" "$asset"; then echo "a build path is left in $program" >&2; exit 1; fi
done
out="$CCID_RELEASE_DIR/cmlp-v${CCID_RELEASE_VERSION}-$target"

# The plan tool must answer with the released version.
[ "$(env -i "$out" --version)" = "cmlp $CCID_RELEASE_VERSION" ] || { echo "cmlp --version does not name $CCID_RELEASE_VERSION" >&2; exit 1; }

# The scripts of the family's jobs, as one archive: tools/ keeps its names under bin/, executable, the same bytes for the same commit. They need python3
# (and bash) at the place they run; the packager points their interpreter there.
mkdir -p "$work/pack/bin"
for tool in tools/cmlp-*; do install -m 0755 "$tool" "$work/pack/bin/$(basename "$tool")"; done
tools="$CCID_RELEASE_DIR/cmlp-tools-v${CCID_RELEASE_VERSION}.tar.gz"
tar --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner -C "$work/pack" -cf - bin | gzip -n -9 >"$tools"
tar -tzf "$tools" | grep -q '^bin/cmlp-drift$' || { echo "the tools archive lacks cmlp-drift" >&2; exit 1; }
if tar -xzOf "$tools" | grep -a -q -E "$work|$cargo_home"; then echo "a build path is left in the tools archive" >&2; exit 1; fi

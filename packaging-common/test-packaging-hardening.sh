#!/bin/sh
# SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
# SPDX-License-Identifier: GPL-3.0-or-later

# Regression tests for packaging security hardening (#770):
# - test-install.sh fails fast on non-numeric LIFE or missing Wayland socket
#   and never expands untrusted package names inside the container shell command
# - compare-packages.sh rejects totaldrop-desktop binaries that keep .rodata,
#   NEEDED, and .text size identical while altering .data or defined symbols
# - build.sh excludes app/android and app/ios from source tarballs
set -eu

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# 1. test-install.sh rejects non-numeric LIFE before touching docker.
touch "$tmp/fake.deb"
if LIFE="6; touch $tmp/pwned" sh "$here/test-install.sh" "$tmp/fake.deb" >/dev/null 2>&1; then
  echo "FAIL: test-install.sh accepted shell metacharacters in LIFE" >&2
  exit 1
fi
test ! -e "$tmp/pwned"

# 2. test-install.sh fails fast when WAYLAND=1 and no wayland-* socket exists.
# Put a fake docker binary ahead of PATH that would fail the test if called.
mkdir -p "$tmp/bin"
cat > "$tmp/bin/docker" <<'EOF'
#!/bin/sh
echo "FAIL: docker was invoked despite invalid inputs: $*" >&2
exit 99
EOF
chmod +x "$tmp/bin/docker"
if PATH="$tmp/bin:$PATH" WAYLAND=1 sh "$here/test-install.sh" "$tmp/fake.deb" >/dev/null 2>&1; then
  echo "FAIL: test-install.sh did not reject missing Wayland socket" >&2
  exit 1
fi

# 3. test-install.sh passes filenames with shell metacharacters safely via -e
#    and a single-quoted container script (no command substitution expansion).
cat > "$tmp/bin/docker" <<'EOF'
#!/bin/sh
for arg in "$@"; do
  printf '%s\n' "$arg"
done > "$OUT_ARGS"
EOF
chmod +x "$tmp/bin/docker"
tricky="$tmp/pkg-\$(touch pwned2).deb"
touch "$tricky"
(cd "$tmp" && OUT_ARGS="$tmp/docker-args.txt" PATH="$tmp/bin:$PATH" WAYLAND=0 \
  sh "$here/test-install.sh" "$tricky")
test ! -e "$tmp/pwned2"
grep -F -- 'PKG_NAME=pkg-$(touch pwned2).deb' "$tmp/docker-args.txt" >/dev/null
grep -F -- '"/pkg/$PKG_NAME"' "$tmp/docker-args.txt" >/dev/null

# 4. compare-packages.sh detects .data mutation even when .rodata, NEEDED,
#    and .text size stay identical (requires cc, dpkg-deb, objcopy, readelf).
if command -v cc >/dev/null 2>&1 && command -v dpkg-deb >/dev/null 2>&1 &&
   command -v objcopy >/dev/null 2>&1 && command -v readelf >/dev/null 2>&1; then
  make_deb() {
    val=$1
    dir=$2
    mkdir -p "$dir/root/DEBIAN" "$dir/root/usr/bin"
    cat > "$dir/root/DEBIAN/control" <<'EOF'
Package: totaldrop
Version: 0.0.1
Architecture: amd64
Maintainer: Test <test@example.com>
Description: test package
EOF
    cat > "$dir/main.c" <<EOF
#include <stdio.h>
volatile int mutable_flag = $val;
int main(void) { return mutable_flag; }
EOF
    cc -O2 "$dir/main.c" -o "$dir/root/usr/bin/totaldrop-desktop"
    mkdir -p "$dir/out"
    dpkg-deb --build "$dir/root" "$dir/out/totaldrop_0.0.1_amd64.deb" >/dev/null
  }
  make_deb 1 "$tmp/deb1"
  make_deb 2 "$tmp/deb2"
  if sh "$here/compare-packages.sh" "$tmp/deb1/out" "$tmp/deb2/out" >/dev/null 2>&1; then
    echo "FAIL: compare-packages.sh ignored a .data difference in totaldrop-desktop" >&2
    exit 1
  fi
fi

# 5. test-install.sh rejects LIFE=0 (which would disable timeout).
if LIFE="0" sh "$here/test-install.sh" "$tmp/fake.deb" >/dev/null 2>&1; then
  echo "FAIL: test-install.sh accepted LIFE=0" >&2
  exit 1
fi

# 6. build.sh excludes app/android and app/ios, passes CARGO_HOME=/tmp/cargo
#    for all containers, and Dockerfiles never leave /opt/rustup or /opt/cargo
#    world-writable or grant NOPASSWD: ALL.
grep -F -- '--exclude=./app/android' "$here/build.sh" >/dev/null
grep -F -- '--exclude=./app/ios' "$here/build.sh" >/dev/null
grep -F -- 'chmod 0440 /etc/sudoers.d/builder' "$here/containers/arch.Dockerfile" >/dev/null
! grep -F -- 'NOPASSWD: ALL' "$here/containers/arch.Dockerfile" >/dev/null
for df in "$here"/containers/*.Dockerfile; do
  ! grep -F -- 'a+rwX' "$df" >/dev/null
done
for df in appimage arch debian fedora; do
  grep -F -- 'a+rX,go-w /opt/rustup /opt/cargo' "$here/containers/$df.Dockerfile" >/dev/null
  grep -F -- 'ENV CARGO_HOME=/tmp/cargo' "$here/containers/$df.Dockerfile" >/dev/null
done
grep -F -- '-e HOME=/tmp -e CARGO_HOME=/tmp/cargo -e SOURCE_DATE_EPOCH' "$here/build.sh" >/dev/null

# 7. openSUSE native privilege drop validates numeric TD_UID/TD_GID and drops
#    bounding/inheritable capabilities with --no-new-privs --inh-caps=-all,
#    and cross-arch Docker builds tag images per target architecture.
grep -F -- 'invalid TD_UID' "$here/build.sh" >/dev/null
grep -F -- 'invalid TD_GID' "$here/build.sh" >/dev/null
grep -F -- 'setpriv --reuid="$TD_UID" --regid="$TD_GID" --clear-groups --no-new-privs --inh-caps=-all' "$here/build.sh" >/dev/null
grep -F -- 'image="totaldrop-build-deb-$deb_arch"' "$here/build.sh" >/dev/null
grep -F -- 'image="totaldrop-build-$format-$rpm_arch"' "$here/build.sh" >/dev/null
grep -F -- 'image="totaldrop-build-appimage-$target_arch"' "$here/build.sh" >/dev/null
grep -F -- 'image="totaldrop-build-deb-$target"' "$here/smoke-package.sh" >/dev/null
grep -F -- 'image="totaldrop-build-rpm-$target"' "$here/smoke-package.sh" >/dev/null
grep -F -- 'image="totaldrop-build-opensuse-$target"' "$here/smoke-package.sh" >/dev/null
grep -F -- 'image="totaldrop-build-appimage-$target"' "$here/smoke-package.sh" >/dev/null
grep -F -- 'resolve_image totaldrop-build-deb-riscv64 totaldrop-build-deb' "$here/check-package-contents.sh" >/dev/null
grep -F -- 'resolve_image totaldrop-build-opensuse-riscv64 totaldrop-build-opensuse' "$here/check-package-contents.sh" >/dev/null

# 8. Per-arch target wrappers never leave /opt/rustup or /opt/cargo
#    world-writable, enforce lintian errors, and keep Flatpak finish-args
#    aligned with the portal-only / no-socket-mount sandbox policy.
repo_root=$(cd "$here/.." && pwd)
for df in \
  "$repo_root/target-x86_64/deb/Dockerfile" \
  "$repo_root/target-arm64/deb/Dockerfile" \
  "$repo_root/target-x86_64/rpm/Dockerfile" \
  "$repo_root/target-arm64/rpm/Dockerfile"; do
  ! grep -F -- 'a+rwX' "$df" >/dev/null
  grep -F -- 'a+rX,go-w /opt/rustup /opt/cargo' "$df" >/dev/null
  grep -F -- 'ENV CARGO_HOME=/tmp/cargo' "$df" >/dev/null
done
for sh_deb in \
  "$repo_root/target-x86_64/deb/build-amd64.sh" \
  "$repo_root/target-arm64/deb/build-arm64.sh"; do
  grep -F -- 'CARGO_HOME=/tmp/cargo' "$sh_deb" >/dev/null
  grep -F -- 'lintian --no-tag-display-limit --fail-on error' "$sh_deb" >/dev/null
  ! grep -E 'lintian.*\|\|[[:space:]]*true' "$sh_deb" >/dev/null
done
for sh_rpm in \
  "$repo_root/target-x86_64/rpm/build-x86_64.sh" \
  "$repo_root/target-arm64/rpm/build-aarch64.sh"; do
  grep -F -- 'CARGO_HOME=/tmp/cargo' "$sh_rpm" >/dev/null
done
for fp_yml in \
  "$here/flatpak/app.totaldrop.TotalDrop.yml" \
  "$repo_root/target-x86_64/flatpak/app.totaldrop.TotalDrop.x86_64.yml" \
  "$repo_root/target-arm64/flatpak/app.totaldrop.TotalDrop.aarch64.yml"; do
  ! grep -F -- '--talk-name=org.freedesktop.Notifications' "$fp_yml" >/dev/null
  ! grep -F -- '--filesystem=xdg-config/kdeglobals:ro' "$fp_yml" >/dev/null
  ! grep -F -- '--filesystem=xdg-run/hypr:ro' "$fp_yml" >/dev/null
  grep -F -- '--filesystem=xdg-config/hypr:ro' "$fp_yml" >/dev/null
  grep -F -- '--filesystem=xdg-config/niri:ro' "$fp_yml" >/dev/null
  grep -F -- '--filesystem=xdg-config/cosmic:ro' "$fp_yml" >/dev/null
done

# 9. Full RELRO across all packaging-common recipes, target cargo-config files,
#    and pinned ubuntu-24.04 runners (#29, totaldrop#1002).
check_relro_count() {
  file=$1
  want=$2
  got=$(grep -v '^[[:space:]]*#' "$here/$file" | grep -cE '(export[[:space:]]+.*RUSTFLAGS|base_a64_rustflags=|RELRO_FLAG[[:space:]]*:=|local[[:space:]]+relro_flag=|RUSTFLAGS:).*-C link-arg=-Wl,-z,relro,-z,now' || true)
  if [ "$got" -lt "$want" ]; then
    echo "FAIL: $file has $got non-comment Full RELRO RUSTFLAGS assignments, expected at least $want" >&2
    exit 1
  fi
}
check_relro_count debian/rules 1
check_relro_count rpm/totaldrop.spec 2
check_relro_count rpm/totaldrop-opensuse.spec 4
check_relro_count arch/PKGBUILD 1
if [ "$(grep -v '^[[:space:]]*#' "$here/arch/PKGBUILD" | grep -cF -- '_append_relro_rustflags' || true)" -lt 3 ]; then
  echo "FAIL: arch/PKGBUILD must define and call _append_relro_rustflags in build() and check()" >&2
  exit 1
fi
check_relro_count alpine/APKBUILD 2
check_relro_count build.sh 2
check_relro_count appimage/build.sh 1
check_relro_count cli/build-linux-cli.sh 1
check_relro_count flatpak/app.totaldrop.TotalDrop.yml 1
check_relro_count snap/snapcraft.yaml 1
if [ "$(grep -v '^[[:space:]]*#' "$here/cli/build-linux-cli.sh" | grep -cF -- '-C link-arg=-z -C link-arg=relro -C link-arg=-z -C link-arg=now' || true)" -lt 1 ]; then
  echo "FAIL: cli/build-linux-cli.sh must pass raw -z relro -z now flags to rust-lld" >&2
  exit 1
fi
if ! grep -v '^[[:space:]]*#' "$here/cli/build-linux-cli.sh" | grep -F -- 'missing Full RELRO (GNU_RELRO + BIND_NOW)' >/dev/null || \
   ! grep -v '^[[:space:]]*#' "$here/cli/build-linux-cli.sh" | grep -F -- 'expected DYNAMIC segment in glibc binary' >/dev/null; then
  echo "FAIL: cli/build-linux-cli.sh must verify GNU_RELRO + BIND_NOW and glibc DYNAMIC segment" >&2
  exit 1
fi
for cfile in appimage/build.sh build.sh; do
  want_c=1
  [ "$cfile" = build.sh ] && want_c=2
  for pat in '-fstack-protector-strong' '-D_GLIBCXX_ASSERTIONS=1' '-Wl,-z,relro -Wl,-z,now'; do
    got_c=$(grep -v '^[[:space:]]*#' "$here/$cfile" | grep -cF -- "$pat" || true)
    if [ "$got_c" -lt "$want_c" ]; then
      echo "FAIL: $cfile has $got_c non-comment '$pat' entries, expected at least $want_c" >&2
      exit 1
    fi
  done
done
for rel in rpm/totaldrop-opensuse.spec cli/build-linux-cli.sh; do
  if grep -v '^[[:space:]]*#' "$here/$rel" | grep -E 'CARGO_TARGET_.*_RUSTFLAGS=' | grep -vE '(-Wl,-z,relro,-z,now|-C link-arg=-z -C link-arg=relro -C link-arg=-z -C link-arg=now|base_a64_rustflags)' >/dev/null; then
    echo "FAIL: $rel has a CARGO_TARGET_*_RUSTFLAGS assignment without Full RELRO" >&2
    exit 1
  fi
done
for cfg in target-x86_64/cargo-config.toml target-arm64/cargo-config.toml target-riscv64/cargo-config.toml; do
  if ! grep -v '^[[:space:]]*#' "$repo_root/$cfg" | grep -F -- 'link-arg=-Wl,-z,relro,-z,now' >/dev/null; then
    echo "FAIL: $cfg missing Full RELRO link-arg" >&2
    exit 1
  fi
done
grep -F -- 'sh packaging-common/linux/install.sh "" /app target/release' "$here/flatpak/app.totaldrop.TotalDrop.yml" >/dev/null
for wf in "$repo_root"/.github/workflows/*.yml; do
  if grep -v '^[[:space:]]*#' "$wf" | grep -F -- 'ubuntu-latest' >/dev/null; then
    echo "FAIL: $wf must not use floating ubuntu-latest runner" >&2
    exit 1
  fi
done

for tw in \
  "$repo_root/target-x86_64/deb/build-amd64.sh" \
  "$repo_root/target-arm64/deb/build-arm64.sh" \
  "$repo_root/target-x86_64/rpm/build-x86_64.sh" \
  "$repo_root/target-arm64/rpm/build-aarch64.sh"; do
  grep -F -- 'TOTALDROP_CARGO_CONFIG_RELRO=1' "$tw" >/dev/null
done
grep -F -- 'ifneq ($(TOTALDROP_CARGO_CONFIG_RELRO),1)' "$here/debian/rules" >/dev/null
grep -F -- 'export DEB_LDFLAGS_MAINT_APPEND += -Wl,-z,relro,-z,now' "$here/debian/rules" >/dev/null
for spec in rpm/totaldrop.spec rpm/totaldrop-opensuse.spec; do
  [ "$(grep -cF -- 'TOTALDROP_CARGO_CONFIG_RELRO:-0' "$here/$spec")" -ge 2 ]
  [ "$(grep -cF -- 'case " ${RUSTFLAGS:-} "' "$here/$spec")" -ge 2 ]
done
grep -F -- 'case " ${RUSTFLAGS:-} "' "$here/appimage/build.sh" >/dev/null
grep -F -- '-Wp,-D_FORTIFY_SOURCE=2' "$here/appimage/build.sh" >/dev/null
grep -F -- 'LC_ALL=C readelf -d -W "$bin"' "$here/cli/build-linux-cli.sh" >/dev/null

if [ "$(grep -v '^[[:space:]]*#' "$here/rpm/totaldrop-opensuse.spec" | grep -cF -- 'export RUSTFLAGS="$base_a64_rustflags"' || true)" -lt 2 ]; then
  echo "FAIL: rpm/totaldrop-opensuse.spec must export RUSTFLAGS on aarch64 so Cargo does not ignore -fuse-ld=bfd" >&2
  exit 1
fi
grep -v '^[[:space:]]*#' "$here/debian/rules" | grep -F -- 'findstring $(RELRO_FLAG),$(RUSTFLAGS)' >/dev/null || { echo "FAIL: debian/rules must protect commas via RELRO_FLAG" >&2; exit 1; }
echo "packaging hardening checks passed"

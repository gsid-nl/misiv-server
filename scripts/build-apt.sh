#!/usr/bin/env bash
# Makes an apt repository of packages: a directory with files for any web server.
#
#   KEY=FINGERPRINT URL=https://apt.misiv.dev scripts/build-apt.sh OUT PACKAGE.deb...
#
# GnuPG has to have the private half of KEY. A package that is in OUT already stays there, so a
# new version only has to be added. It needs dpkg-dev and apt-utils.
set -euo pipefail
umask 022
: "${KEY:?the fingerprint of the key to sign with}" "${URL:?the address the repository will have}"
out=$1
shift

mkdir -p "$out/pool"
for deb in "$@"; do
  name=$(dpkg-deb -f "$deb" Package)_$(dpkg-deb -f "$deb" Version)_$(dpkg-deb -f "$deb" Architecture).deb
  # Who installed a version has to get the same file again.
  if [ -e "$out/pool/$name" ] && ! cmp -s "$deb" "$out/pool/$name"; then
    echo "$name is in the repository already, and is not the same" >&2
    exit 1
  fi
  install -m 0644 "$deb" "$out/pool/$name"
done

cd "$out"
dist=dists/stable
rm -rf "$dist"
for arch in amd64 arm64; do
  mkdir -p "$dist/main/binary-$arch"
  dpkg-scanpackages --multiversion --arch "$arch" pool >"$dist/main/binary-$arch/Packages" 2>/dev/null
  gzip -9kn "$dist/main/binary-$arch/Packages"
done
release=$(mktemp)
trap 'rm -f "$release"' EXIT
apt-ftparchive -o APT::FTPArchive::Release::Origin=Misiv -o APT::FTPArchive::Release::Label=Misiv \
  -o APT::FTPArchive::Release::Suite=stable -o APT::FTPArchive::Release::Codename=stable \
  -o APT::FTPArchive::Release::Components=main -o "APT::FTPArchive::Release::Architectures=amd64 arm64" \
  release "$dist" >"$release"
install -m 0644 "$release" "$dist/Release"
gpg --batch --yes --local-user "$KEY" --clearsign -o "$dist/InRelease" "$dist/Release"
gpg --batch --yes --local-user "$KEY" --armor --detach-sign -o "$dist/Release.gpg" "$dist/Release"

# All that somebody needs, in one file for /etc/apt/sources.list.d. The key only counts for this
# repository.
{
  printf 'Types: deb\nURIs: %s\nSuites: stable\nComponents: main\nSigned-By:\n' "${URL%/}"
  gpg --armor --export "$KEY" | sed 's/^$/./; s/^/ /'
} >misiv.sources

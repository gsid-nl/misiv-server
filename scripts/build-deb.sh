#!/usr/bin/env bash
# Makes dist/misiv-server_VERSION_ARCH.deb, with Go and dpkg-deb.
#
#   scripts/build-deb.sh                        for this machine
#   ARCH=arm64 VERSION=1.2.0 scripts/build-deb.sh
#
# Without VERSION it is the tag of the commit, or a version between the last tag and the next.
set -euo pipefail
umask 022
cd "$(dirname "$0")/.."

ARCH=${ARCH:-$(go env GOARCH)}
if [ -z "${VERSION:-}" ] && ! VERSION=$(git describe --tags --exact-match 2>/dev/null); then
  VERSION=$(git describe --tags --abbrev=0 2>/dev/null || echo 0.0.0)+git$(git log -1 --format=%cd --date=format:%Y%m%d%H%M%S).$(git rev-parse --short HEAD)
fi

root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
chmod 755 "$root"
doc=$root/usr/share/doc/misiv-server
mkdir -p "$root/DEBIAN" "$root/usr/bin" "$root/usr/sbin" "$root/usr/lib/systemd/system" "$root/usr/share/misiv-server/crowdsec" "$doc" dist

GOOS=linux GOARCH=$ARCH CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$root/usr/bin/misiv-server" ./cmd/misiv-server
# The program is this command too, under that name; some programs look for it in /usr/lib.
ln -s ../bin/misiv-server "$root/usr/sbin/sendmail"
ln -s ../sbin/sendmail "$root/usr/lib/sendmail"
install -m 0644 packaging/misiv-server.service packaging/misiv-queue.service "$root/usr/lib/systemd/system/"
install -m 0644 packaging/misiv-server.conf "$root/usr/share/misiv-server/"
install -m 0755 packaging/certbot-hook "$root/usr/share/misiv-server/"
install -m 0644 packaging/crowdsec/*.yaml "$root/usr/share/misiv-server/crowdsec/"
install -m 0644 docs/install.md docs/configuration.md docs/logs.md docs/admin-api.md docs/openpgp.md docs/directory.md "$doc/"

# The licenses of everything in the program, which have to come along.
{
  echo "Misiv server, https://github.com/gsid-nl/misiv-server"
  echo "Copyright 2026 GSID. License: AGPL-3.0-only, or a commercial license from GSID."
  echo
  cat LICENSE
  GOOS=linux GOARCH=$ARCH CGO_ENABLED=0 go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/misiv-server | sort -u |
    while read -r module version dir; do
      printf '\n%s\n\nThis program contains %s %s, https://%s, with this license:\n\n' "$(printf '=%.0s' {1..78})" "$module" "$version" "$module"
      cat "$dir/LICENSE"
    done
  echo
  echo "The standard library of Go has the same license as golang.org/x/crypto."
} >"$doc/copyright"

# To Debian, 1.2.0-beta.1 would come after 1.2.0.
size=$(du -sk --exclude=DEBIAN "$root" | cut -f1)
sed -e "s/@VERSION@/${VERSION//-/\~}/" -e "s/@ARCH@/$ARCH/" -e "s/@SIZE@/$size/" packaging/debian/control >"$root/DEBIAN/control"
install -m 0755 packaging/debian/postinst packaging/debian/prerm packaging/debian/postrm "$root/DEBIAN/"

deb=dist/misiv-server_${VERSION}_$ARCH.deb
dpkg-deb --root-owner-group -Zxz --build "$root" "$deb" >/dev/null
echo "$deb"

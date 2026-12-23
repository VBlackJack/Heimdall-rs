#!/usr/bin/env bash
#
# Copyright 2026 Julien Bombled
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# Assembles the release archive of one system in dist/, from the build in target/release.
# Run from the repository root: scripts/package-release.sh <tag> <target>

set -euo pipefail
shopt -s nullglob

fail() {
    echo "package-release: $*" >&2
    exit 1
}

[ $# -eq 2 ] || fail "usage: package-release.sh <tag> <target>"
tag=$1
target=$2
[[ $tag =~ ^v[0-9]{4}\.[0-9]{6}$ ]] || fail "not a release tag: $tag"
version=${tag#v}
case $target in
    x86_64-pc-windows-msvc) system=windows exe=heimdall-rs.exe extension=zip ;;
    x86_64-unknown-linux-gnu) system=linux exe=heimdall-rs extension=tar.gz ;;
    *) fail "unknown target: $target" ;;
esac
name=Heimdall-rs_${version}_${system}-x86_64
stage=dist/$name
rm -rf "$stage" "dist/$name.$extension"
mkdir -p "$stage/third-party-licenses/rust-standard-library"

install -m 755 "target/release/$exe" "$stage/$exe"
# At their repository paths, so that the relative links between them still work. A pattern
# that matches nothing is left out here and reported by the content check.
cp -r --parents README*.md SECURITY*.md CHANGELOG.md LICENSE THIRD-PARTY-NOTICES*.md \
    docs data/packs crates/heimdall-ui/assets/fonts/*-LICENSE.txt \
    vendor/PATCHES.md vendor/ironrdp-*/LICENSE-* vendor/two-face "$stage/"

cat >"$stage/BUILD-INFO.txt" <<INFO
tag: $tag
commit: $(git rev-parse HEAD)
target: $target
runner image: ${ImageOS:-unknown} ${ImageVersion:-unknown}
rustc: $(rustc --version)
INFO

# The licence texts of every crate linked into the executable.
licences=$stage/third-party-licenses
# With forward slashes: a Windows path holds backslashes, which a pattern reads as escapes.
registry=$(printf '%s' "${CARGO_HOME:-$HOME/.cargo}" | tr '\\' '/')/registry/src
# No colour, whatever CARGO_TERM_COLOR says: a coloured (*) would escape the sed below.
list=$(cargo tree --color never --locked -p heimdall-ui --target "$target" -e no-build,no-dev,no-proc-macro \
    --prefix none --format '{p}|{l}|{r}' | sed 's/ (\*)$//' | LC_ALL=C sort -u)
[ -n "$list" ] || fail "cargo tree listed no crate"

printf 'crate\tversion\tlicence\trepository\ttext\n' >"$licences/INDEX.txt"
count=0
iced_text=
iced_wanted=
while IFS='|' read -r package licence repository; do
    # A path package, this workspace's or a vendored one, says where it is: not listed here.
    case $package in
        *' ('*) continue ;;
    esac
    crate=${package%% *}
    release=${package##* v}
    # found: a licence file of the crate itself. covered: a licence of a part of its code
    # only, named like DRUID_LICENSE, which says nothing of the rest of the crate.
    found=0
    covered=
    sources=("$registry"/*/"$crate-$release")
    [ "${#sources[@]}" -gt 0 ] || fail "the sources of $crate $release are not in $registry"
    for source in "${sources[@]}"; do
        while IFS= read -r -d '' file; do
            relative=${file#"$source"/}
            mkdir -p "$licences/$crate-$release/$(dirname "$relative")"
            cp -f "$file" "$licences/$crate-$release/$relative"
            case ${relative##*/} in
                *_[Ll][Ii][Cc][Ee][Nn][CcSs][Ee]) covered="$crate-$release/ and " ;;
                *) found=1 ;;
            esac
        done < <(find "$source" -type f \( -iname 'licen[cs]e*' -o -iname 'copying*' \
            -o -iname 'copyright*' -o -iname 'notice*' -o -iname 'unlicense*' -o -iname '*_licen[cs]e' \) \
            ! -iname '*.rs' -print0)
    done
    if [ "$found" -eq 1 ]; then
        where=$crate-$release/
        if [ "$crate" = iced ]; then iced_text=$where; fi
    elif [[ $crate == iced_* ]]; then
        where="the licence of iced, in iced-*/"
        iced_wanted=$crate
    elif [[ $licence == *Apache-2.0* ]]; then
        where="the LICENSE file at the top of this archive (Apache-2.0)"
    elif [[ " $licence " =~ (' '|'/')(BSL-1\.0|CC0-1\.0)(' OR '|'/'|' '$) ]] &&
        [[ $licence != *' AND '* ]]; then
        where="no notice needed with a binary"
    else
        fail "no licence text for $crate $release (licence: ${licence:-none stated})"
    fi
    if [ "$found" -eq 0 ]; then where=$covered$where; fi
    printf '%s\t%s\t%s\t%s\t%s\n' "$crate" "$release" "$licence" "$repository" "$where" \
        >>"$licences/INDEX.txt"
    count=$((count + 1))
done <<<"$list"
[ -z "$iced_wanted" ] || [ -n "$iced_text" ] ||
    fail "$iced_wanted has no licence file and iced's own was not found"

documentation=$(rustc --print sysroot | tr '\\' '/')/share/doc/rust
cp -r "$documentation/COPYRIGHT-library.html" "$documentation/licenses" \
    "$licences/rust-standard-library/"

case $extension in
    zip) (cd dist && 7z a -tzip "$name.zip" "$name" >/dev/null) ;;
    tar.gz) tar -C dist --owner=0 --group=0 --numeric-owner -czf "dist/$name.tar.gz" "$name" ;;
esac
# Only the archive is left in dist/.
rm -rf "$stage"
echo "crates listed: $count"
echo "archive: dist/$name.$extension, $(wc -c <"dist/$name.$extension") bytes"

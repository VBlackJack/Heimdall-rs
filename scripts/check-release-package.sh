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
# Checks the content of an unpacked release archive, and the links of the release notes.
# Run from the repository root: scripts/check-release-package.sh <tag> <target> <folder>
# where <folder> is the one the archive was unpacked into.

set -euo pipefail
shopt -s nullglob

fail() {
    echo "check-release-package: $*" >&2
    exit 1
}

[ $# -eq 3 ] || fail "usage: check-release-package.sh <tag> <target> <folder>"
tag=$1
target=$2
unpacked=$3
[[ $tag =~ ^v[0-9]{4}\.[0-9]{6}$ ]] || fail "not a release tag: $tag"
case $target in
    x86_64-pc-windows-msvc) system=windows exe=heimdall-rs.exe ;;
    x86_64-unknown-linux-gnu) system=linux exe=heimdall-rs ;;
    *) fail "unknown target: $target" ;;
esac
name=Heimdall-rs_${tag#v}_${system}-x86_64

shopt -s dotglob
entries=("$unpacked"/*)
shopt -u dotglob
[ "${#entries[@]}" -eq 1 ] && [ "${entries[0]}" = "$unpacked/$name" ] && [ -d "${entries[0]}" ] ||
    fail "expected the single top folder $name, found: ${entries[*]}"
top=$unpacked/$name

echo "::group::Content of $name"
(cd "$unpacked" && find "$name" -exec ls -ld {} + | LC_ALL=C sort -k9)
echo "::endgroup::"
if [ -f "$top/third-party-licenses/INDEX.txt" ]; then
    echo "::group::third-party-licenses/INDEX.txt"
    cat "$top/third-party-licenses/INDEX.txt"
    echo "::endgroup::"
fi

missing=0
want() {
    local path
    for path in "$@"; do
        # A folder must be there; a file must be there and hold something.
        if [ ! -e "$top/$path" ] || { [ -f "$top/$path" ] && [ ! -s "$top/$path" ]; }; then
            echo "missing or empty: $path" >&2
            missing=1
        fi
    done
}
want "$exe" LICENSE THIRD-PARTY-NOTICES.md THIRD-PARTY-NOTICES.fr.md README.md README.fr.md \
    SECURITY.md SECURITY.fr.md CHANGELOG.md docs data/packs vendor/PATCHES.md \
    crates/heimdall-ui/assets/fonts/FiraSans-LICENSE.txt \
    crates/heimdall-ui/assets/fonts/SourceCodePro-LICENSE.txt \
    vendor/two-face/acknowledgements-0.4.5.md vendor/two-face/acknowledgements-0.5.2.md \
    third-party-licenses/INDEX.txt \
    third-party-licenses/rust-standard-library/COPYRIGHT-library.html \
    third-party-licenses/rust-standard-library/licenses BUILD-INFO.txt
for crate in ironrdp-connector ironrdp-rdpdr ironrdp-session; do
    want "vendor/$crate/LICENSE-APACHE" "vendor/$crate/LICENSE-MIT"
done
[ "$missing" -eq 0 ] || fail "the archive is incomplete"
if [ "$system" = linux ]; then
    [ -x "$top/$exe" ] || fail "$exe has no executable bit"
fi

# The index is read by people: plain text, each crate and version once.
index=$top/third-party-licenses/INDEX.txt
if LC_ALL=C grep -q $'\033' "$index"; then fail "INDEX.txt holds colour codes"; fi
repeated=$(cut -f1,2 "$index" | LC_ALL=C sort | uniq -d)
[ -z "$repeated" ] || fail "INDEX.txt lists these crates twice: $repeated"

# Every link of the release notes to a file at this tag must name a path of the repository.
broken=0
for notes in "docs/release-notes/$tag.md" "docs/fr/release-notes/$tag.md"; do
    [ -f "$notes" ] || fail "no release notes: $notes"
    while IFS= read -r path; do
        path=${path%/}
        if git cat-file -e "HEAD:$path" 2>/dev/null; then
            echo "link: $path"
        else
            echo "broken link in $notes: $path" >&2
            broken=1
        fi
    done < <(grep -oE "/blob/${tag//./\\.}/[^])#?\"'<>\` ]+" "$notes" |
        sed -e "s|^/blob/$tag/||" -e 's/[.,;:]*$//')
done
[ "$broken" -eq 0 ] || fail "the release notes link to files that do not exist"
echo "content of $name: complete"

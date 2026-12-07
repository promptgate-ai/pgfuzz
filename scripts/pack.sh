#!/bin/sh
# PromptGate — AI Gateway Platform
# Copyright © Akyros Labs LLC.
#
# Packs a release folder reproducibly: the same files give the same
# archive, byte for byte, so a re-run of the release job builds what an
# interrupted one already uploaded (scripts/publish-r2.sh then skips it).
# File dates come from SOURCE_DATE_EPOCH (the commit), names are sorted,
# owners are 0. Needs GNU tar (the release runs on Ubuntu) and zip.
#
#   SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) scripts/pack.sh <folder> tar.gz|zip
set -eu

dir="${1:?usage: pack.sh <folder> tar.gz|zip}"
ext="${2:?usage: pack.sh <folder> tar.gz|zip}"
: "${SOURCE_DATE_EPOCH:?SOURCE_DATE_EPOCH is required}"
export TZ=UTC

find "$dir" -exec touch -d "@$SOURCE_DATE_EPOCH" {} +
case "$ext" in
tar.gz)
	tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 \
		--numeric-owner -cf - "$dir" | gzip -n -9 > "$dir.tar.gz" ;;
zip)
	rm -f "$dir.zip"
	find "$dir" | LC_ALL=C sort | zip -q -X -@ "$dir.zip" ;;
*)
	echo "pack.sh: unknown format $ext" >&2
	exit 1 ;;
esac
echo "$dir.$ext"

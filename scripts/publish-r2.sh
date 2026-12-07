#!/bin/sh
# PromptGate — AI Gateway Platform
# Copyright © Akyros Labs LLC.
#
# Uploads a pgfuzz release to Cloudflare R2, install.promptgate.dev/pgfuzz/<tag>/.
#
#   scripts/publish-r2.sh <tag> <file>…     # checksums.txt among the files
#
# Environment: R2_ACCOUNT_ID, R2_BUCKET, AWS_ACCESS_KEY_ID,
# AWS_SECRET_ACCESS_KEY; PUBLISH_TRIES and PUBLISH_PAUSE tune the retries.
#
# Every upload is retried with a growing pause (R2 times out now and
# then). checksums.txt goes last and marks the release as published: then
# the script refuses. Before that, a re-run skips files already there with
# the same SHA-256 (recorded with each upload) and refuses different ones
# - a published version never changes.
set -eu

tag="${1:?usage: publish-r2.sh <tag> <file>…}"
shift
: "${R2_ACCOUNT_ID:?R2_ACCOUNT_ID is required}"
: "${R2_BUCKET:?R2_BUCKET is required}"
ENDPOINT="https://$R2_ACCOUNT_ID.r2.cloudflarestorage.com"
PREFIX="pgfuzz/$tag"
TRIES="${PUBLISH_TRIES:-5}"
PAUSE="${PUBLISH_PAUSE:-2}"

# R2 does not implement the newer default S3 integrity checksums.
export AWS_DEFAULT_REGION=auto
export AWS_REQUEST_CHECKSUM_CALCULATION=when_required
export AWS_RESPONSE_CHECKSUM_VALIDATION=when_required
export AWS_RETRY_MODE=standard
export AWS_MAX_ATTEMPTS=5

aws_() { aws --endpoint-url "$ENDPOINT" "$@"; }

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d' ' -f1
	else
		shasum -a 256 "$1" | cut -d' ' -f1
	fi
}

# remote_sha prints an object's recorded sha256, "None" without one, ""
# when it isn't there.
remote_sha() {
	aws_ s3api head-object --bucket "$R2_BUCKET" --key "$1" \
		--query 'Metadata.sha256' --output text 2>/dev/null || true
}

put() {
	file="$1" key="$2" sum="$3"
	n=1 wait="$PAUSE"
	while ! aws_ s3 cp "$file" "s3://$R2_BUCKET/$key" --only-show-errors \
		--metadata "sha256=$sum" --cache-control "public, max-age=31536000, immutable"; do
		if [ "$n" -ge "$TRIES" ]; then
			echo "publish-r2: $key failed $n times" >&2
			return 1
		fi
		echo "publish-r2: $key failed, try $((n + 1)) of $TRIES in ${wait}s" >&2
		sleep "$wait"
		n=$((n + 1)) wait=$((wait * 2))
	done
	echo "uploaded $key"
}

sums=""
for f in "$@"; do
	[ "$(basename "$f")" = checksums.txt ] && sums="$f"
done
[ -n "$sums" ] || { echo "publish-r2: checksums.txt is not among the files" >&2; exit 1; }
if [ -n "$(remote_sha "$PREFIX/checksums.txt")" ]; then
	echo "pgfuzz $tag is already published - refusing to overwrite" >&2
	exit 1
fi

for f in "$@"; do
	[ "$f" = "$sums" ] && continue
	key="$PREFIX/$(basename "$f")"
	sum="$(sha256 "$f")"
	have="$(remote_sha "$key")"
	if [ "$have" = "$sum" ]; then
		echo "already there $key"
		continue
	fi
	if [ -n "$have" ]; then
		echo "publish-r2: $key exists and may differ - a published version never changes" >&2
		exit 1
	fi
	put "$f" "$key" "$sum"
done
put "$sums" "$PREFIX/checksums.txt" "$(sha256 "$sums")"
echo "Published pgfuzz $tag."

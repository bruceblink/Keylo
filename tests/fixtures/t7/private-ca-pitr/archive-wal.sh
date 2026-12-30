#!/bin/sh
set -eu

# Publish complete WAL files atomically so recovery never reads a partial copy.
source_file="$1"
archive_file="/archive/$2"
if [ -f "$archive_file" ]; then
    cmp -s "$source_file" "$archive_file"
    exit "$?"
fi
cp "$source_file" "$archive_file.tmp"
mv "$archive_file.tmp" "$archive_file"

#!/bin/sh
# Run only inside the disposable Debian base, with a fresh private output.
set -eu
export LC_ALL=C
sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/debian.sources
apt-get update -o APT::Update::Error-Mode=any
cd /audit
mkdir indexes sources
cp /var/lib/apt/lists/*InRelease indexes/
for file in /var/lib/apt/lists/*_Packages* /var/lib/apt/lists/*_Sources*; do
    name=${file##*/}
    /usr/lib/apt/apt-helper cat-file "$file" > "indexes/${name%.lz4}"
done
cut -f4,5 ./*.tsv | sort -u > requested
cd sources
while read -r name version; do
    set -- "$@" "$name=$version"
done < ../requested
apt-get source --download-only --only-source -o Acquire::Retries=3 "$@"

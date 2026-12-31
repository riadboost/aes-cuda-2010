#!/bin/sh
# Compares AESLite with OpenSSL (aes-128-ecb) on 1000 random blocks and a random key.
set -eu
bin=$1
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
key=$(openssl rand -hex 16)
openssl rand -out "$dir/plain" 16000
"$bin" --encrypt "$key" < "$dir/plain" > "$dir/aeslite"
openssl enc -aes-128-ecb -nopad -K "$key" -in "$dir/plain" -out "$dir/openssl"
if cmp "$dir/aeslite" "$dir/openssl"; then
	echo "OK     1000 blocks identical to OpenSSL"
else
	echo "ERROR  output differs from OpenSSL (key $key)"
	exit 1
fi

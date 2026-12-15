#!/bin/sh
# Construct a deterministic lock for the XML fixtures made inside the guests.
fixture_lock() {
    _fixture_manifest=$1
    shift
    _fixture_dir=${_fixture_manifest%/*}
    _fixture_name=${_fixture_manifest##*/}
    _fixture_name=${_fixture_name%.xml}.lock
    _fixture_lock=$_fixture_dir/$_fixture_name
    printf '<lock version="1">\n' > "$_fixture_lock"
    for _fixture_file do
        _fixture_digest=$(sha256sum "$_fixture_dir/$_fixture_file")
        _fixture_digest=${_fixture_digest%% *}
        _fixture_size=$(wc -c < "$_fixture_dir/$_fixture_file")
        _fixture_size=$((_fixture_size + 0))
        printf '<object file="%s" size="%s" sha256="%s"/>\n' \
            "$_fixture_file" "$_fixture_size" "$_fixture_digest" >> "$_fixture_lock"
    done
    printf '</lock>\n' >> "$_fixture_lock"
    _fixture_digest=$(sha256sum "$_fixture_lock")
    _fixture_digest=${_fixture_digest%% *}
    _fixture_size=$(wc -c < "$_fixture_lock")
    _fixture_size=$((_fixture_size + 0))
    sed -i 's|<lockfile [^>]*/>||g' "$_fixture_manifest"
    sed -i "s|<deployment\([^>]*\)>|<deployment\1><lockfile file=\"$_fixture_name\" sha256=\"$_fixture_digest\" size=\"$_fixture_size\" security-generation=\"1\"/>|" "$_fixture_manifest"
}

# These guest-generated deployments contain only local VM and recommendation
# names without whitespace; nested documents use fixture_lock explicitly.
fixture_lock_vms() {
    _fixture_manifest=$1
    set -- $(grep -oE '(module|recommendations)="[^"]+"' "$_fixture_manifest" | cut -d '"' -f2 | sort -u)
    fixture_lock "$_fixture_manifest" "$@"
}

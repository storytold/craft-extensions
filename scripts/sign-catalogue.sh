#!/usr/bin/env bash
# Build a metadata-only publication from reviewed inputs on the protected signing runner.
set -euo pipefail

if (( $# < 6 )); then
    printf '%s\n' "Usage: $0 ROOT_JSON CATALOGUE_JSON RELEASE_ARCHIVES PREVIOUS_VERSION OUTPUT KEY_SOURCE [KEY_SOURCE ...]" >&2
    exit 2
fi

root=$1
catalogue=$2
archives=$3
previous=$4
output=$5
shift 5

if [[ -e "$output" || -L "$output" ]]; then
    printf '%s\n' "Publish into a new output directory." >&2
    exit 2
fi

jq -e '.signed.roles.root | .threshold == 2 and (.keyids | unique | length) == 3' "$root" >/dev/null
project="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
parent="$(cd -- "$(dirname -- "$output")" && pwd -P)"
scratch="$(mktemp -d "$parent/.extension-catalogue.XXXXXXXX")"
trap 'rm -rf -- "$scratch"' EXIT
mkdir -- "$scratch/input"
cp -- "$catalogue" "$scratch/input/catalogue.json"

version="$(cargo run --quiet --locked --manifest-path "$project/Cargo.toml" -p craft-ext-store --example check-catalogue -- \
    "$scratch/input/catalogue.json" "$archives" "$previous")"
signers=()
for signer in "$@"; do
    signers+=(--key "$signer")
done

tuftool create --root "$root" "${signers[@]}" --add-targets "$scratch/input" \
    --targets-version "$version" --snapshot-version "$version" --timestamp-version "$version" \
    --targets-expires 'in 7 days' --snapshot-expires 'in 7 days' --timestamp-expires 'in 1 day' \
    --outdir "$scratch/signed"

# tuftool links target files to its input. Materialize those files for the independent Hub build.
mkdir -- "$scratch/assets"
cp -RL -- "$scratch/signed/." "$scratch/assets/"

# Keep the signed root history available to clients shipped with older trusted roots.
for historical_root in "$(dirname -- "$root")"/*.root.json; do
    [[ -f "$historical_root" ]] || continue
    name="$(basename -- "$historical_root")"
    [[ "$name" =~ ^[1-9][0-9]*\.root\.json$ ]] || continue
    if [[ ! -e "$scratch/assets/metadata/$name" ]]; then
        cp -- "$historical_root" "$scratch/assets/metadata/$name"
    fi
done

file_url() {
    python3 -c 'import pathlib, sys; print(pathlib.Path(sys.argv[1]).resolve().as_uri() + "/")' "$1"
}
tuftool download --root "$root" --metadata-url "$(file_url "$scratch/assets/metadata")" \
    --targets-url "$(file_url "$scratch/assets/targets")" --target-name catalogue.json "$scratch/check"
cmp -- "$scratch/input/catalogue.json" "$scratch/check/catalogue.json"
mv -- "$scratch/assets" "$output"

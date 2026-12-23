#!/bin/sh
# The pre-push hook lets a clean commit through and stops a vulnerable one, even when git attributes try to hide it.
set -eu
repo=$PWD
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
"$repo/.github/scripts/make-samples.sh" "$dir/samples"
git init -q --bare "$dir/remote"
git init -q "$dir/work"
cd "$dir/work"
git config user.name test
git config user.email test@example.com
git remote add origin "$dir/remote"
cp "$repo/examples/pre-push" .git/hooks/pre-push

cp "$dir/samples/clean/app.py" .
git add . && git commit -qm clean
git push -q origin HEAD:main

cp "$dir/samples/bad/app.py" .
echo 'app.py export-ignore' > .gitattributes
git add . && git commit -qm bad
if git push -q origin HEAD:main; then echo "a vulnerable commit was pushed" >&2; exit 1; fi
echo "pre-push hook works"

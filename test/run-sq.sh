#!/bin/sh
# Runs the sqedit tests with a temporary sq home. Needs vim and sq; gpg only
# for the hidden recipient test, which is skipped without it.
set -eu
cd "$(dirname "$0")/.."
# The path has to be short, gpg-agent puts a unix socket into it.
DIR=$(mktemp -d "${GPGEDIT_TESTDIR:-/tmp}/sqedit.XXXXXX")
SEQUOIA_HOME=$DIR/sq
# sq also asks gpg-agent for secret keys: give it an empty one
GNUPGHOME=$DIR/gnupg
export SEQUOIA_HOME GNUPGHOME DIR
cleanup() {
  command -v gpgconf >/dev/null && gpgconf --kill all >/dev/null 2>&1
  pkill -f "sequoia-keystore.*$DIR" 2>/dev/null
  rm -rf "$DIR"
}
trap 'cleanup || true' EXIT
trap 'exit 1' INT TERM
mkdir -m 700 "$GNUPGHOME" "$SEQUOIA_HOME"

q() { sq --batch "$@"; }
fpr() { q cert list --gossip --unusable "$1" 2>/dev/null | awk '/^ - [0-9A-F]+$/ { print $2; exit }'; }

q key generate --own-key --without-password --rev-cert /dev/null \
  --userid 'Alice Own <alice@example.test>' >/dev/null 2>&1
for user in 'Bob Test <bob@example.test>' 'Carol Old <carol@example.test>' \
            'Dora One <dora1@example.test>' 'Dora Two <dora2@example.test>'; do
  q key generate --shared-key --without-password --rev-cert /dev/null --userid "$user" >/dev/null 2>&1
done
# only in a file, so the cert store does not know the signer
q key generate --shared-key --without-password --rev-cert /dev/null \
  --userid 'Signer <signer@example.test>' --output "$DIR/signer.key" >/dev/null 2>&1
ALICE=$(fpr alice) BOB=$(fpr bob) CAROL=$(fpr 'carol old')

printf 'line1\nuser: \303\244\303\266\npass: x%%#!y\n' > "$DIR/plain"
e() { q encrypt --without-signature "$@" "$DIR/plain" 2>/dev/null; }
e --binary --for "$ALICE" --for "$BOB" --output "$DIR/ok file.gpg"
e --for "$ALICE" --for "$BOB" --output "$DIR/armor.gpg"
e --binary --for "$ALICE" --for "$CAROL" --output "$DIR/revoked.gpg"
e --binary --for "$BOB" --output "$DIR/foreign.gpg"
printf 'pw' > "$DIR/password"
e --binary --for "$ALICE" --with-password-file "$DIR/password" --output "$DIR/password.gpg"
q encrypt --binary --for "$ALICE" --signer-file "$DIR/signer.key" \
  --output "$DIR/signed.gpg" "$DIR/plain" 2>/dev/null
if command -v gpg >/dev/null; then
  q cert export --cert "$ALICE" 2>/dev/null | gpg --batch --quiet --import 2>/dev/null
  gpg --batch --quiet --trust-model always -R "$ALICE" -o "$DIR/hidden.gpg" -e "$DIR/plain"
fi
chmod 640 "$DIR/ok file.gpg"

q key revoke --cert "$CAROL" --reason retired --message gone >/dev/null 2>&1
q key generate --shared-key --without-password --rev-cert /dev/null \
  --userid 'Carol New <carol@example.test>' >/dev/null 2>&1
for user in bob 'carol old' 'carol new' dora1 dora2; do
  q key delete --cert "$(fpr "$user")" >/dev/null 2>&1
done

mkdir "$DIR/tmp" "$DIR/bin"
# sq wrapper that looks for plaintext in temporary files while sq is in use
SQ=$(command -v sq)
export SQ
cat > "$DIR/bin/sq" <<'END'
#!/bin/sh
leak() { grep -rlE 'line1|line-new' "$DIR/tmp" >> "$DIR/leaks" 2>/dev/null; }
leak
"$SQ" "$@"
rc=$?
leak
exit $rc
END
chmod +x "$DIR/bin/sq"

# Vim passes its own input on to the commands it runs and quits on end of file,
# so give it an input that stays open.
mkfifo "$DIR/input"
exec 3<> "$DIR/input"
rc=0
PATH=$DIR/bin:$PATH TMPDIR=$DIR/tmp vim -N -u NONE -i "$DIR/viminfo" -es \
  -c 'set undofile' -c "let &directory = \$DIR .. '/tmp'" -c "let &undodir = \$DIR .. '/tmp'" \
  -c 'let g:sqedit_enable = 1' -S plugin/sqedit.vim -S test/test-sq.vim <&3 || rc=$?
# Vim's exit code is useless here: with -es every expected error message counts.
# Without a result file it gave up before the end.
cat "$DIR/result" 2>/dev/null || echo "vim stopped before the end (exit code $rc)"
grep -q '^done: .* 0 failures$' "$DIR/result"

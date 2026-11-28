#!/bin/sh
# Proves the API layer against real servers: each mode sends what it says and finds the planted bug.
#   BUGHUNT=target/release/bughunt tests/e2e-api.sh
# Needs python3, uv and network access for uv's first downloads.
set -u
bin=${BUGHUNT:-bughunt}
here=$(cd "$(dirname "$0")/../examples/api" && pwd)
work=$(mktemp -d)
pids=""
cleanup() { for p in $pids; do kill "$p" 2>/dev/null; done; rm -rf "$work"; }
trap cleanup EXIT INT TERM
fail() { echo "e2e api: $1" >&2; exit 1; }
sent() { cut -d' ' -f1 "$work/$1.log" | sort -u | tr '\n' ' '; }
start() { "$@" & pids="$pids $!"; }

start python3 -I "$here/rest.py" "$work/rest.log"
start python3 -I "$here/bola.py"
start uv run --quiet --with graphql-core python -I "$here/graphql.py" "$work/graphql.log"
start uv run --quiet --python 3.13 --with grpcio-tools --with grpcio-reflection python -I "$here/grpc/server.py" "$work/grpc.log"
sleep 30

run() { # name, expected status, bughunt arguments...
  name=$1; want=$2; shift 2
  "$bin" api --out-dir "$work/out" "$@" > "$work/$name.out" 2>&1
  got=$?
  cat "$work/$name.out"
  [ "$got" = "$want" ] || fail "$name: exit status $got, expected $want"
}
has() { grep -q -- "$2" "$work/$1.out" || fail "$1: the report does not say: $2"; }

run rest-read 1 --url http://127.0.0.1:8771 --spec "$here/rest.json"
has rest-read "server-error"
[ "$(sent rest)" = "GET " ] || fail "a read-only REST run sent: $(sent rest)"
: > "$work/rest.log"

run rest-full 1 --url http://127.0.0.1:8771 --spec "$here/rest.json" --full
for m in DELETE POST PUT PATCH QUERY TRACE OPTIONS; do
  sent rest | grep -qw "$m" || fail "--full did not send $m: $(sent rest)"
done

run graphql-read 1 --url http://127.0.0.1:8772 --graphql /graphql
has graphql-read "server-error"
[ "$(sent graphql)" = "QUERY " ] || fail "a read-only GraphQL run sent: $(sent graphql)"
: > "$work/graphql.log"
run graphql-full 1 --url http://127.0.0.1:8772 --graphql /graphql --full
sent graphql | grep -qw MUTATION || fail "--full sent no GraphQL mutation"

run grpc-read 2 --url grpc://127.0.0.1:8773
[ ! -s "$work/grpc.log" ] || fail "a refused gRPC run still called the server"
run grpc-write 1 --url grpc://127.0.0.1:8773 --write
has grpc-write "server-error"

printf 'alice-made-up-token\n' > "$work/alice"; printf 'bob-made-up-token\n' > "$work/bob"
run bola 1 --url http://127.0.0.1:8774 --spec "$here/bola.json" --peer "alice=$work/alice" --peer "bob=$work/bob" --examples 20
has bola "other-users-data-readable"
if grep -rq made-up-token "$work/out" "$work"/*.out; then fail "a token was kept"; fi

echo "e2e api: ok"

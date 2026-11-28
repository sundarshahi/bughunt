# API test servers

Four small servers with planted bugs, one per kind of API bughunt attacks. Each writes down every
request it receives, so `tests/e2e-api.sh` can check what bughunt really sent, not only what it
reported:

| Server | Kind | Planted bug |
|---|---|---|
| `rest.py` + `rest.json` | REST | a server error on a non-numeric id |
| `graphql.py` | GraphQL | an unhandled error on a negative id |
| `grpc/server.py` | gRPC (with reflection) | an unhandled error on a negative id |
| `bola.py` + `bola.json` | REST, two users | any user can read any user's order |

The script proves, among other things, that a read-only run sends only GET (REST) and only queries
(GraphQL), and that `--full` sends every method, including ones the description does not list.

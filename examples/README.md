# Example targets

One tiny project per language, each with two fuzz targets:

- **sound** checks a promise that holds (decoding what was encoded gives the original back);
- **planted** has a bug on purpose, which a fuzzer finds in seconds.

They are what `tests/e2e.sh` runs in CI to prove each language's runner against the real fuzzer:
`sound` must come out clean and `planted` must fail. They are also the shortest working example of
a target in each language.

```sh
bughunt fuzz examples/python --seconds 20
```

<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/wordmark.svg">
    <img src="brand/wordmark-print.svg" alt="Stillproof" height="56">
  </picture>
</h1>

**Prove a photo is unedited, and when it was taken.** Stillproof doesn't
guess whether a photo looks real. It proves where the file came from: the
phone signs the file's fingerprint at capture, and the fingerprint is
anchored on Stellar. Anyone can check the file and its receipt, with no
account and no trust in us.

**Try it:** open the [browser verifier](https://stillproof-labs.github.io/stillproof/)
and press *Try a sample photo*. The sample was anchored on Stellar testnet,
and its receipt and validator proof are embedded in the JPEG. Your browser
checks the signature, the Merkle proof and the validators' signatures on the
anchoring ledger, with no service of ours involved. Download
[`web/sample.jpg`](web/sample.jpg) and `stillproof verify sample.jpg` gives
the same verdict.

This repository holds the protocol and the tools for checking it:

| | |
|---|---|
| [`SPEC.md`](SPEC.md) | The protocol: claims, signatures, the Merkle tree, the anchor transaction and receipts |
| [`testdata/vectors.json`](testdata/vectors.json) | Test vectors every implementation must reproduce |
| `claim`, `merkle`, `receipt` | Go packages for the spec, including full verification against Horizon, or against the validators with a proof (§8.2) |
| `embed` | Receipts embedded in JPEGs as a C2PA manifest (SPEC.md §8.3) |
| `cmd/stillproof` | `stillproof verify FILE [RECEIPT]` and `embed`, plus `keygen` and `sign` for development. A receipt's validator proof is checked with the [`externalize`](https://github.com/Externalize-Labs/externalize) CLI (v0.3.0 or later) if it is on `PATH`; without it, Horizon |
| `web`, `cmd/wasm` | The browser verifier: drop in a photo, with or without its receipt. The same Go checks, compiled to WebAssembly |

The rest of the project:

- [`stillproof-anchor`](https://github.com/stillproof-labs/stillproof-anchor):
  the service that batches fingerprints and anchors them on Stellar.
- [`stillproof-app`](https://github.com/stillproof-labs/stillproof-app): the
  capture app, built in React Native.

Where the project is going, and what's in scope, is in
[`docs/PRD.md`](docs/PRD.md).

## What a receipt proves, and what it doesn't

A valid receipt proves three things:
- the file is unchanged since the device signed it;
- which device key signed it;
- that it existed no later than a specific Stellar ledger's close time.

It does not prove the scene is genuine: a photo of a screen verifies too.

## Development

```sh
go test ./...
go test ./claim -update   # regenerate the test vectors, only on purpose

# the browser verifier, at http://localhost:8000/?anchor=<service URL>
scripts/build-web.sh && python3 -m http.server -d web
```

## License

[Apache-2.0](LICENSE)

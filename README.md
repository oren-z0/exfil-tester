# Basic Exfil Tester

Generate a **fake** PSBT, sign it with an air-gapped hardware wallet (SeedSigner, Specter DIY, …), and compare the result byte-for-byte against the expected deterministic signatures (RFC 6979). Signatures that differ from the deterministic expectation can indicate nonce-based seed exfiltration.

A single offline HTML file is produced so you can run the tool without a network.

**Repository:** https://github.com/oren-z0/exfil-tester  
**Online demo:** https://niot.space/exfil-tester.html

## Warning

Even if this tool finds no problem with the signed transactions, it does **not** mean that a hardware wallet with malicious firmware cannot exfiltrate the seed in the future. For example, custom firmware could start exfiltration only after X transactions, at a specific block height, on specific UTXOs, for a specific range of amounts, only for custom multisig, etc.

**Never enter a real seed phrase** that has been or will be used for real Bitcoin.

## Quick start (development)

```bash
npm install
npm test
npm run dev
```

Open the printed localhost URL. Use the form to generate a throwaway seed, random inputs/outputs, export the PSBT (base64 or animated `ur:crypto-psbt` QR), sign on the wallet, then paste/scan the result back for a green/red verdict.

## Offline single-file build

```bash
npm run build
```

This writes a self-contained `dist/index.html` (JS/CSS inlined). Open it from disk, or — if the camera is blocked under `file://` — serve the folder:

```bash
cd dist
python -m http.server 8000
```

Then open `http://localhost:8000/`.

## CI and releases

- **Every push / PR:** GitHub Actions runs tests, builds the single-file HTML, and uploads it as a workflow artifact (`exfil-tester-html`, kept 14 days).
- **Version tags (`v*`):** pushing a tag such as `v0.1.0` creates a [GitHub Release](https://github.com/oren-z0/exfil-tester/releases) with `exfil-tester-v0.1.0.html` attached (the recommended download for users). The tag version is injected into the page banner.

```bash
# after bumping / committing on main:
git tag v0.1.0
git push origin v0.1.0
```

## How comparison works

1. The page builds a mainnet native-segwit (BIP84) PSBT with `witnessUtxo` + BIP32 derivation metadata (no real prev-txs).
2. It pre-computes the final network transaction for each known deterministic nonce algorithm:
   - **RFC 6979 + low-R grinding** — Bitcoin Core / embit (SeedSigner, Specter DIY, Krux) / bitcoinjs `lowR`
   - **RFC 6979 plain** — trezor-crypto family and others
3. Wallet returns (often a trimmed signed PSBT via animated BC-UR). Signatures are merged into the local PSBT, finalized, and the extracted tx hex is compared.

BBQr is not used: Specter DIY does not support it. Seed import defaults to Compact SeedQR (raw binary entropy). Use the selector above the seed QR to switch to Standard SeedQR (numeric BIP-39 word indices). Both formats are supported by SeedSigner and Specter DIY.

## Regenerating embit golden fixtures

The tests include byte-identical signed transactions produced by [embit](https://github.com/diybitcoinhardware/embit) (`grind=True` / `grind=False`), the library SeedSigner and Specter DIY use:

```bash
python3 -m venv .venv
.venv/bin/pip install embit
.venv/bin/python scripts/gen_embit_fixtures.py
npm test
```

## Stack

Vite, TypeScript, Tailwind CSS 4, Alpine.js, `@scure/btc-signer` / `@noble/curves`, `qrcode`, `@ngraveio/bc-ur`, `jsQR`, vitest (+ bitcoinjs-lib / tiny-secp256k1 cross-checks).

## License

MIT

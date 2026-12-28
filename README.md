<h1 align="center">
  <a href="https://tronweb.network">
    <img align="center" src="https://raw.githubusercontent.com/tronprotocol/tronweb/master/assets/logo.png"/>
  </a>
</h1>

<p align="center">
  <a href="https://discord.gg/FgvVFQgdCW">
    <img src="https://img.shields.io/badge/chat-on%20discord-brightgreen.svg">
  </a>

  <a href="https://github.com/tron-nile-testnet/tronweb/issues">
    <img src="https://img.shields.io/github/issues/tron-nile-testnet/tronweb.svg">
  </a>

  <a href="https://github.com/tron-nile-testnet/tronweb/pulls">
    <img src="https://img.shields.io/github/issues-pr/tron-nile-testnet/tronweb.svg">
  </a>

  <a href="https://github.com/tron-nile-testnet/tronweb/graphs/contributors">
    <img src="https://img.shields.io/github/contributors/tron-nile-testnet/tronweb.svg">
  </a>

  <a href="LICENSE">
    <img src="https://img.shields.io/github/license/tron-nile-testnet/tronweb.svg">
  </a>
</p>

> **TronWeb for the Nile testnet**
>
> [tron-nile-testnet/tronweb](https://github.com/tron-nile-testnet/tronweb) is a fork of [Tron Protocol’s TronWeb](https://github.com/tronprotocol/tronweb). It adds post-quantum transaction signatures for the Nile testnet.
>
> Install the fork from a Git ref, a release tarball or a local clone. The npm registry package `tronweb` tracks upstream. See [Installation](#installation) for details.
>
> ```bash
> npm install github:tron-nile-testnet/tronweb#pq_sig
> ```
>
> The package name remains `tronweb`. See [Post-Quantum Signatures (Nile)](#post-quantum-signatures-nile) for the additional APIs.

## What is TronWeb?

TronWeb is a JavaScript and TypeScript SDK for interacting with the TRON network. See the [upstream 6.x API documentation](https://tronweb.network/docu/docs/intro/) for the shared API and [the fork’s issue tracker](https://github.com/tron-nile-testnet/tronweb/issues) for Nile-specific questions.

## Compatibility
- The Node.js build supports `^22.24.0 || ^24.24.0 || >=26.15.1`. Node.js 24.24.0 or later in the 24.x LTS line is recommended.
- Version built for browsers with more than 0.25% market share

You can access either version specifically from the dist folder.

TronWeb is also compatible with frontend frameworks such as:
- Angular
- React
- Vue.

You can also ship TronWeb in a Chrome extension.

## Recent History

For recent history, see the [CHANGELOG](CHANGELOG.md) — entries with `+pq-nile.N` describe changes to this fork. You can check it out for:
- New features
- Dependencies update
- Bug fix

## Installation

To use `tronweb/pq`, install this fork using one of the methods below. The examples use npm and import the package as `tronweb`.

### From GitHub by git ref (branch, tag or commit)

```bash
npm install github:tron-nile-testnet/tronweb#pq_sig            # the branch
npm install github:tron-nile-testnet/tronweb#<tag-or-commit>   # a release tag or a specific commit
```

Git installs run `prepare` to build `lib/` and `dist/`. Use a [supported Node.js version](#compatibility) and make sure Git is on the PATH. If install scripts are disabled, use a prebuilt tarball.

### From a release

Choose a prebuilt `tronweb-<version>.tgz` asset when one is available on the [release page](https://github.com/tron-nile-testnet/tronweb/releases). It includes `lib/` and `dist/`.

```bash
npm install ./tronweb-6.5.3+pq-nile.0.tgz
npm install https://github.com/tron-nile-testnet/tronweb/releases/download/<tag>/tronweb-<version>.tgz
```

Do **not** install the release page's auto-generated *Source code* archives (`.zip` / `.tar.gz`): npm runs no build for tarball installs, the install succeeds silently, and `require('tronweb')` then fails with `Cannot find module '.../node_modules/tronweb/lib/commonjs/index.js'`. If you only have sources, use the git ref or the clone path.

### From a local clone

```bash
git clone --branch pq_sig https://github.com/tron-nile-testnet/tronweb.git
cd tronweb && npm install        # runs prepare: builds lib/ and dist/ (npm run build:all rebuilds after changes)
npm pack                         # → tronweb-6.5.3+pq-nile.0.tgz, install it as above
```

To use the clone directly from another project, `npm install /path/to/tronweb` (a symlink into `node_modules/tronweb`) or `npm link` — requiring the clone by filesystem path does not reach the `tronweb/pq` subpath export.

### Checking what you installed

Check `node_modules/tronweb/package.json` for the fork version. For example, `6.5.3+pq-nile.0` identifies a build based on TronWeb 6.5.3. Plugin checks use `TronWeb.version`, which reports `6.5.3`. SemVer ignores build metadata when comparing versions, so use the Git ref to distinguish fork builds.

### Browser

Every install path above yields `node_modules/tronweb/dist/TronWeb.js`, the UMD bundle. Copy it to your working folder:
```
cp node_modules/tronweb/dist/TronWeb.js ./js/tronweb.js
```
so that you can call it in your HTML page as
```
<script src="./js/tronweb.js"></script>
```

There are no npm or CDN (unpkg / jsDelivr) mirrors of this fork — anything they serve under the name `tronweb` is the upstream library. The bundle carries the PQ signature verifiers, so `TronWeb.Trx.pqRecover` works from it; key generation and signing need Node.js or a bundler and the `tronweb/pq` entry point (see [Not supported](#not-supported)).

## Testnet

Nile is a Tron testnet. To use it use the following endpoint:
```
https://nile.trongrid.io
```
Get some Nile TRX at https://nileex.io/join/getJoinPage and play with it.
Anything you do should be explorable on https://nile.tronscan.org

## Post-Quantum Signatures (Nile)

The fork supports **FN_DSA_512** (Falcon-512) and **ML_DSA_44** (ML-DSA-44). Check scheme availability on the connected node before use. PQ signatures cover the 32-byte `txID` and travel in `pq_auth_sig`. A mixed transaction also carries ECDSA signatures in `signature`.

Import key generation and signing helpers from `tronweb/pq`. The main entry includes the verifiers for `Trx.pqRecover`. When reading node responses, check for the optional `signature` and `witness_signature` fields.

### Quick start

```javascript
import { TronWeb } from 'tronweb';
import { FnDsa512, createPQSigner, assertSchemeEnabled } from 'tronweb/pq';

const tronWeb = new TronWeb({ fullHost: 'https://nile.trongrid.io' });

// Addresses are yours to supply — every example below refers to these two
// identifiers rather than hard-coding an address.
const recipientAddress = '<base58 address you are sending to>';
const contractAddress = '<base58 address of the contract you are calling>'; // e.g. a TRC20 token

// 1. Generate a Falcon-512 key pair (or import one — see "Key formats" below)
const key = FnDsa512.generateKeyPair();
console.log(key.address.base58); // T... — fund this address on Nile before sending

// 2. Wrap the key in a signer object
const signer = createPQSigner({ scheme: 'FN_DSA_512', privateKey: key.privateKey });

// 3. Fail fast if the scheme is not activated on the connected network
await assertSchemeEnabled(tronWeb, 'FN_DSA_512');

// 4. Build a transaction owned by the PQ address
const transaction = await tronWeb.transactionBuilder.sendTrx(
    recipientAddress,
    1_000_000, // amount in sun (1 TRX)
    key.address.base58
);

// 5. Sign it — the PQ signature lands in `pq_auth_sig`, not `signature`
const signedTransaction = await tronWeb.trx.signPQ(transaction, signer);

// 6. (Optional) verify locally before broadcasting: pqRecover checks the
//    signature against the txID and the txID against the payload, and throws
//    if either fails
console.log(tronWeb.trx.pqRecover(signedTransaction)); // [ key.address.base58 ]

// 7. Broadcast
const broadcast = await tronWeb.trx.sendRawTransaction(signedTransaction);
if (broadcast.result !== true) throw new Error(broadcast.code || 'Broadcast failed');

// 8. Wait for a confirmed receipt and report execution failures
const receipt = await tronWeb.trx.waitForTransactionReceipt({
    hash: broadcast.transaction.txID,
    throwOnRevert: true,
});
console.log(receipt.id, receipt.blockNumber);
```

Each call to `generateKeyPair()` creates a fresh key pair. Store `key.privateKey` securely before funding the address. Falcon key generation can vary across platforms, so persist the 2176-byte expanded key. You can obtain test TRX from the [Nile faucet](https://nileex.io/join/getJoinPage).

### Supported API surface

- `trx.sign(transaction, signer)` and `trx.multiSign(transaction, signer, permissionId)` accept a `TronPQSigner`. Mixed ECDSA and PQ signers contribute to the same permission threshold. Adding the same PQ signer twice raises an error.
- `trx.signPQ(transaction, signer, multisig?)` requires a PQ signer and rejects private-key strings.
- `trx.getCanDelegatedMaxSize(address, 'BANDWIDTH', { pqScheme: signer.scheme })` asks the node to reserve bandwidth for an `FN_DSA_512` or `ML_DSA_44` signature. The same option works with `trx.raw`. Omitting the scheme keeps the ECDSA estimate. The scheme has no effect on `ENERGY` queries.
- `trx.sendRawTransaction()` accepts a nonempty `pq_auth_sig` array on its own or alongside `signature`. JSON broadcasts require exactly one contract. Omit `raw_data.auths` or use `null` or `[]`.
- `trx.waitForTransactionReceipt({ hash })` queries the SolidityNode by default. Set `confirmed: false` to check inclusion on the FullNode.
- `Trx.pqRecover(transaction)` verifies up to five PQ entries against the txID and returns their addresses in entry order. It throws for an invalid signature or too many entries. Use `Trx.ecRecover` to recover the ECDSA signers on a mixed transaction.

The `tronweb/pq` entry exports `FnDsa512` and `MlDsa44` for key generation, import, signing, verification and address derivation. Use `createPQSigner({ scheme, privateKey, publicKey?, address? })` for a local signer. If supplied, `publicKey` and `address` must match the private key.

Hardware wallets and remote signers can implement `TronPQSigner` with `scheme`, `address`, `publicKey` and `signDigest(digest)`. The SDK snapshots the signer fields before signing and checks that the address matches the public key.

### Key formats

Pass keys as hex strings or `Uint8Array` values. `keyPairFromPrivateKey` identifies the representation by length.

| Scheme | Accepted private-key inputs | Public key | Signature |
| ------ | --------------------------- | ---------- | --------- |
| `FN_DSA_512` | 48-byte seed (derivation only) · 1280-byte bare key (`f‖g‖F`, the TIP-899 node-key form) · 2176-byte persisted key (`f‖g‖F‖h`) | 896 bytes | 617–667 bytes (variable) |
| `ML_DSA_44` | 32-byte seed · 2560-byte private key | 1312 bytes | 2420 bytes |

For transaction examples, see the [private-network fixtures](test/fixtures/pq-onchain-transactions.json). The keys in these fixtures are for local tests only.

### Smart contract calls

Two ways to send a state-changing contract call from a PQ account:

**1. Wallet-adapter pattern.** `contract.method().send()` signs through `tronWeb.trx.sign`, and its implementation explicitly supports the sign function being replaced — the same mechanism browser wallets use:

```javascript
tronWeb.setAddress(signer.address);
const originalSign = tronWeb.trx.sign.bind(tronWeb.trx);
tronWeb.trx.sign = (transaction) => originalSign(transaction, signer);

const contract = await tronWeb.contract().at(contractAddress);
const txID = await contract
    .transfer(recipientAddress, 1_000_000)
    .send({ feeLimit: 100_000_000 });
```

Capture the original `sign` before replacing it, as above — do not route the replacement through `trx.signPQ`, which itself delegates to `trx.sign` and would recurse.

**2. Manual three-step** — build, sign, broadcast:

```javascript
const { transaction } = await tronWeb.transactionBuilder.triggerSmartContract(
    contractAddress,
    'transfer(address,uint256)',
    { feeLimit: 100_000_000 },
    [
        { type: 'address', value: recipientAddress },
        { type: 'uint256', value: 1_000_000 },
    ],
    signer.address
);
const signed = await tronWeb.trx.signPQ(transaction, signer);
const broadcast = await tronWeb.trx.sendRawTransaction(signed);
```

### Network, fees and runtime requirements

- **Scheme activation.** Check `isSchemeEnabled(tronWeb, scheme)` or call `assertSchemeEnabled` before building a transaction. These helpers read `getAllowFnDsa512` or `getAllowMlDsa44` from the connected node.
- **Bandwidth.** PQ signatures increase the serialized transaction size. Bandwidth charges depend on the transaction, account resources and network parameters.
- **Node.js version.** Use a [supported Node.js version](#compatibility) for both ESM and CommonJS. Both entry points load the ESM-only `@noble/post-quantum` package.
- **Wire format.** Use the exact JSON field names `pq_auth_sig`, `public_key` and `signature` when constructing transactions manually.

### Not supported

- **Browser `<script>` / CDN builds.** `dist/TronWeb.js` carries the signature verifiers — `Trx.pqRecover` works from it — but no key generation or signing: those are only available from Node.js or a bundler via the `tronweb/pq` subpath.
- **`options.privateKey` on convenience methods.** `trx.sendTrx` / `sendToken` / `freezeBalance` etc. accept only a private-key *string*; PQ private keys are 2176/2560 bytes and do not fit that API. Build the transaction with `transactionBuilder`, then `signPQ` + `sendRawTransaction`, as in the quick start.
- **Message signing.** `signMessage` / `signMessageV2` are ECDSA-only; passing a `TronPQSigner` to `trx.sign(message, ...)` throws — the PQ protocol only covers transaction signatures.
- **Altering a PQ-signed transaction.** `transactionBuilder.alterTransaction`, `extendExpiration` and `addUpdateData` refuse transactions carrying a nonempty `pq_auth_sig` — changing `raw_data` would change the `txID` and silently invalidate the signature.
- **`ecRecover` on PQ signatures.** Recovers ECDSA signers only: a mixed transaction yields its ECDSA signers without the PQ co-signers, and a pure-PQ transaction throws. Use `Trx.pqRecover` for the PQ signers (it verifies each entry; no `tronweb/pq` import is needed).

### Testing

Run `npm run test:pq` from a clone of this repository for offline tests. The suite includes Falcon and ML-DSA transfers recorded on a local private network. See [onchainFixtures.ts](test/pq/onchainFixtures.ts) for their provenance.

The same command also runs a node-backed suite, `test/pq/onchain.test.ts`, when pointed at a PQ-enabled node with both schemes active. It signs, broadcasts and confirms real Falcon, ML-DSA and mixed ECDSA + PQ multisig transactions, and checks that the node rejects malformed `pq_auth_sig` entries. It spends funds and installs a permission, so run it against a private network only, never Nile or mainnet:

```bash
PQ_NODE=http://127.0.0.1:16667 PRIVATE_KEY=<funded ECDSA key on that node> npm run test:pq
# add PQ_RECORD_FIXTURES=1 to regenerate test/fixtures/pq-onchain-transactions.json from the run,
# then run `npm run test:pq` again without PQ_NODE: the recording run still loaded the previous fixture
```

Without `PQ_NODE` and `PRIVATE_KEY` that suite is skipped and the run stays offline.

Use the [local TRE network](#your-local-private-network-for-heavy-testing) for standard regression tests. The PQ integration suite needs a private java-tron node with both schemes enabled. See the [Nile testnet repository](https://github.com/tron-nile-testnet/nile-testnet) for node sources.

## Your local private network for heavy testing

You can set up a local private TRON network using the **TRON Runtime Environment (TRE)**. This is a Docker-based local blockchain runtime that provides a full TRON network for development, testing, and automation.

To do it you must [install Docker](https://docs.docker.com/install/) and, when ready, run a command like

```bash
docker run -it -p 9090:9090 --rm --name tron tronbox/tre:dev
```

Once running, the local node will be available at: http://localhost:9090

[More details about TRE](https://hub.docker.com/r/tronbox/tre)

> **Note:** the TRE image runs stock java-tron **without** the post-quantum protocol upgrade — use it for the standard test suite, and use [Nile or a PQ-enabled private network](#post-quantum-signatures-nile) for PQ signatures.

## Creating an Instance

First of all, in your typescript file, define TronWeb:

```typescript
import { TronWeb, utils as TronWebUtils, Trx, TransactionBuilder, Contract, Event, Plugin } from 'tronweb';
```

Please note that this is not the same as v5.x. If you want to dive into more differences, check out [migration guide](https://tronweb.network/docu/docs/Migrating%20from%20v5)

When you instantiate TronWeb you can define

* fullNode
* solidityNode
* eventServer
* privateKey

you can also set a

* fullHost

which works as a jolly. If you do so, though, the more precise specification has priority.
Supposing you are using a server which provides everything, like TronGrid, you can instantiate TronWeb as:

```js
const tronWeb = new TronWeb({
    fullHost: 'https://api.trongrid.io',
    headers: { "TRON-PRO-API-KEY": 'your api key' },
    privateKey: 'your private key'
})
```

For retro-compatibility, though, you can continue to use the old approach, where any parameter is passed separately:
```js
const tronWeb = new TronWeb(fullNode, solidityNode, eventServer, privateKey)
tronWeb.setHeader({ "TRON-PRO-API-KEY": 'your api key' });
```

If you are, for example, using a server as full and solidity node, and another server for the events, you can set it as:

```js
const tronWeb = new TronWeb({
    fullHost: 'https://api.trongrid.io',
    eventServer: 'https://api.someotherevent.io',
    privateKey: 'your private key'
  }
)
```

If you are using different servers for anything, you can do
```js
const tronWeb = new TronWeb({
    fullNode: 'https://some-node.tld',
    solidityNode: 'https://some-other-node.tld',
    eventServer: 'https://some-event-server.tld',
    privateKey: 'your private key'
  }
)
```

## FAQ

1. Cannot destructure property 'Transaction' of 'globalThis.TronWebProto' as it is undefined.

This is a problem caused by webpack as it doesn't load cjs file correctly. To solve this problem, you need to add a new rule like below:
```
{
      test: /\.cjs$/,
      type: 'javascript/auto'
}
```

For more questions, please refer to [TronWeb Doc](https://tronweb.network/docu/docs/Migrating%20from%20v5#faq).

## Integrity Check

For a Git installation, check the resolved commit in the lockfile against your intended Git ref. For a prebuilt tarball, compare the file's checksum with a trusted checksum for that fork release when available.

## Contributions

In order to contribute you can

* fork this repo and clone it locally
* install the dependencies — `npm i` (this also runs `prepare`, which builds `lib/` and `dist/`)
* do your changes to the code
* rebuild — `npm run build:all`; to try the clone from another project use `npm install /path/to/clone` or `npm link` (see [Installation](#installation))
* run a local [private network](#your-local-private-network-for-heavy-testing)
* run the tests — `npm run test`
* push your changes and open a pull request

Report issues with the fork on [GitHub](https://github.com/tron-nile-testnet/tronweb/issues).


## Licence

TronWeb is distributed under a MIT licence.



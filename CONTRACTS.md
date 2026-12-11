# ForkSUI internal contracts (builders: follow exactly; disjoint ownership)

Root: ~/workspace/forksui/product/  Node 24, TypeScript 5, @mysten/sui 1.45.2 (installed).
Build: `npx tsc` -> dist/ mirroring src/. ESM ("type":"module"), module NodeNext, target ES2022.
Imports between areas use relative paths with .js extension (NodeNext).

Engine binary: ~/workspace/forksui/gate0/sui-fork (1.85.3-f396059cfb6f) for local e2e;
product discovery order: $FORKSUI_ENGINE, .forksui/bin/sui-fork, ~/.forksui/bin/sui-fork,
PATH sui-fork, then gate0 path only via env in tests (never hardcode gate0 in shipped code paths
except as documented dev fallback behind FORKSUI_DEV_ENGINE=1... simpler: no gate0 hardcode;
CLI doctor tells user to run `forksui engine pull`; e2e sets FORKSUI_ENGINE).

## A. src/engine/ exports (index.ts)
```ts
export const ENGINE_PIN = { tag:'mainnet-v1.85.3',
  manifestDigest:'sha256:14b9567daae9a0551a5a3e80023fb530dc6c67fd78a43fc55d02ac5491c3fa14',
  layerDigest:'sha256:7733b197e9174a4d0d83624e4addd543bd38423f1a6ccf8da37dc0878a5b4e16' }
export class MainnetRefusalError extends Error {}
export function assertLoopbackRpc(url:string):void  // throws MainnetRefusalError unless 127.0.0.1/localhost/::1
export interface ForkConfig { network?:string; checkpoint?:number; port?:number;
  dataDir:string; seedAddresses?:string[]; seedObjects?:string[]; binaryPath?:string }
export interface ForkStatus { epoch:number; checkpoint:number; timestampMs:number;
  forkedAtCheckpoint:number; rpcUrl:string; pid?:number }
export class Engine { constructor(cfg:ForkConfig); readonly rpcUrl:string; readonly config:ForkConfig;
  start():Promise<ForkStatus>;            // spawn detached, wait status, write state file <dataDir>/../state.json
  stop():Promise<void>;                   // kill pid from state/child
  status():Promise<ForkStatus>;           // via `sui-fork --json status --rpc-addr host:port` (check exact CLI flags with --help)
  warp(seconds:number):Promise<{digest?:string;status:ForkStatus}>;
  advanceCheckpoint():Promise<ForkStatus>;
  isRunning():Promise<boolean>; }
export function findBinary(explicit?:string):string|null
export function pullEngine(destDir:string):Promise<{path:string;version:string;digest:string}>
  // Docker Hub registry HTTP API anonymous token -> manifest -> layer -> extract usr/local/bin/sui-fork
  // (arm64: tag mainnet-v1.85.3-arm64). Verify layer sha256 == ENGINE_PIN.layerDigest (amd64).
export function readState(stateDir:string):any|null  // .forksui/state.json
```
sui-fork CLI: `start --network mainnet --checkpoint N --data-dir D --rpc-addr 127.0.0.1:PORT
[--address A]... [--object O]...`; `advance-clock --duration-ms MS --rpc-addr ...`;
`advance-checkpoint --rpc-addr ...`; `--json status --rpc-addr ...` (verify flag order via --help).

## B. src/sdk/ exports (index.ts) — imports ../engine/index.js
```ts
export interface TaintEntry { kind:'impersonate'|'warp'|'deal'|'advance'|'snapshot'|'revert'|'execute';
  phase:'setup'|'exploit'; detail:string; at:string }
export interface JournalEntry { kind:string; digest?:string; detail:string; at:string }
export class Fork { rpcUrl:string; client:any; engine:Engine|null; taint:TaintEntry[]; journal:JournalEntry[];
  as(address:string):Actor; ephemeral():Promise<Actor>;   // ephemeral: random address, funded via deal from whale seed if configured else throws clear error
  deal(address:string, amountMist:bigint|number, opts?:{from?:string}):Promise<string>; // digest; strategy: impersonate whale/from -> split+transfer; taint-logged
  warp(seconds:number):Promise<void>; advanceCheckpoint():Promise<void>;
  snapshot():Promise<string>; revert(id:string):Promise<void>; // stop->copy dataDir->restart (owned engine only, else throw)
  phase(p:'setup'|'exploit'):void; close():Promise<void>; status():Promise<ForkStatus>; }
export class Actor { address:string;
  execute(tx:any):Promise<any>;  // sets sender, auto gas payment (getOwnedObjects SUI coins, BCS balance last8 LE), gasPrice 100, budget default 50_000_000; empty signatures []
  transferSui(to:string, amountMist:bigint|number):Promise<any>; }
export async function createFork(opts:{network?:string;checkpoint?:number;port?:number;dataDir?:string;
  seedAddresses?:string[];seedObjects?:string[];binaryPath?:string;rpcUrl?:string;whale?:string;
  start?:boolean}):Promise<Fork>  // rpcUrl given => assertLoopbackRpc FIRST (mainnet refusal), attach mode
export function expectAbort(p:Promise<any>, code?:number|string):Promise<any>
export function expectEvent(result:any, typeIncludes:string):void
export async function expectBalance(fork:Fork,address:string,coinType:string,expected:bigint):Promise<void>
  // via listBalances/getAllBalances (getBalance broken on fork - Gate0 evidence)
export async function selectGasCoins(client:any,address:string):Promise<{objectId:string;version:string;digest:string;balance:bigint}[]>
```
Impersonation execute (proven Gate0 run2, probe-impersonate.mjs):
bytes=await tx.build(); client.transactionExecutionService.executeTransaction(
 {transaction:{bcs:{value:bytes}}, signatures:[]}) -> response.transaction {digest, effects, balanceChanges}
SuiGrpcClient from '@mysten/sui/grpc', Transaction from '@mysten/sui/transactions', network:'mainnet'.

## C. src/cli/ + bin/forksui
Commands: init [--checkpoint N] [--port P], start, stop, status, warp <seconds>, advance,
test [dir], run <file>, report [--out f], doctor, engine pull|status. Global --json.
Config forksui.toml (hand parser, no deps): network, checkpoint, port,
seed_addresses=[...], seed_objects=[...], whale="0x..".
State/data under .forksui/ (data/, state.json, runs/, bin/).
Exit codes: 0 ok, 1 test fail, 2 usage, 3 infra, 4 seed/abort.
Banner on start: fidelity line. bin/forksui: #!/usr/bin/env node import '../dist/cli/main.js' (main self-executes).
CLI imports engine/sdk/report/runner per contracts.

## D. src/report/ + src/runner/
```ts
export const FIDELITY_FOOTER:string  // exact DECISION §3 wording + non-guarantees summary
export interface RunRecord { id:string; startedAt:string; network:string; checkpoint:number;
  engineVersion?:string; seedAddresses:string[]; seedObjects:string[];
  journal:JournalEntry[]; taint:TaintEntry[]; tests:{name:string;ok:boolean;detail?:string}[];
  balances?:{address:string;coinType:string;before:string;after:string}[]; command:string }
export function writeRunRecord(dir:string, rec:RunRecord):string // path .forksui/runs/<id>.json
export function generateReport(rec:RunRecord):string // Bibek format: title, summary, pinned checkpoint,
  // exact rerun command, journal table, taint split setup vs exploit (watermark privileged exploit),
  // balance table, proves/doesn't-prove, angles-tried scaffold, FIDELITY_FOOTER
export async function runForkTests(opts:{dir:string;fork:any}):Promise<{name:string;ok:boolean;detail?:string}[]>
  // discover *.fork.ts/*.fork.js (ts via tsx? NO dep: support .fork.js/.mjs + .fork.ts compiled by tsc if present;
  // simplest: import .js/.mjs; for .ts, use node type-stripping (Node24 --experimental-strip-types default on for .ts? verify)
  // each module default export async (fork,t)=>{} or named `tests` array; t = {assert, expectAbort...}
```

## E. packaging/docs
package.json name forksui version 0.1.0 MIT type module bin {forksui: bin/forksui}
exports {".":"./dist/sdk/index.js","./test":"./dist/runner/index.js"}
scripts {build:"tsc", test:"npm run build && node --test test/", }
deps @mysten/sui 1.45.2; devDeps typescript ^5, @types/node.
README.md with mandatory fidelity wording, quickstart, cheatcode table, safety, known gaps.
examples/basic.fork.js, examples/impersonate-warp.fork.js (runnable via forksui test examples or node)
templates/attacker-package/ placeholder Move.toml + README. LICENSE MIT. .gitignore. CHANGELOG.md.
tsconfig.json is coordinator-owned (already written) - do not edit.

## Tests (each builder, own file test/<area>.test.mjs, import from ../dist/...)
node:test, no network except engine e2e guarded by FORKSUI_E2E=1.
Safety test (B or C): createFork({rpcUrl:'https://fullnode.mainnet.sui.io:443'}) rejects MainnetRefusalError.

## Steer (Bibek): Move testing on mainnet fork = core surface
F. src/move/ exports: buildPackage(dir,{suiBin?}) -> {modules:Uint8Array[]|base64[], dependencies:string[], digest}
   via `sui move build --dump-bytecode-as-base64 --build-env mainnet` (compiler only, NEVER sui client publish,
   never touch Published.toml - hash-guard test), publishPackage(fork, actor, dir) -> {packageId, upgradeCapId?, digest, effects}
   PTB tx.publish({modules,dependencies}) + transfer UpgradeCap to actor, executed via actor.execute (empty sig).
   callEntry(actor,{packageId,module,function,typeArguments?,arguments builder callback}) helper or documented PTB pattern.
   Record .forksui/Pub.fork.toml.
   Example: examples/move-counter/ Move package (counter + vault reading Clock 0x6 / interacting with real mainnet
   object e.g. SUI coin / 0x6) + counter.fork.js test: publish on fork, create, increment, assert object/event/abort.
G. Runner per-test isolation: snapshot before each test / revert after (fork.snapshot/revert if available,
   opt-out {isolation:false}), gas reporting per test from journal/effects, forge-style PASS/FAIL lines + summary.
   Assertions: t.expectEvent/expectBalance/expectObject/expectAbort wired to SDK helpers.

## Mainnet-equivalence stamp (Bibek requirement)
H. src/stamp/index.ts: computeStamp(taint, opts?) -> {color:'GREEN'|'YELLOW'|'RED', reasons:string[], summary:string}
   GREEN: exploit permissionless, own funded account, no cheatcodes in exploit (fork pass = mainnet pass at pin)
   YELLOW: cheatcodes in setup only (deal/warp/impersonate-setup) or stale pin (>24h default) or no exploit steps recorded
   RED: impersonation/deal/warp/advance/epoch/randomness/validator-read inside exploit (payout path only, not proven)
   formatStamp(stamp)->string with emoji. Stamp in CLI test output, run record JSON, report header (coordinator integrates).

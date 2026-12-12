// SuiForge Wave 11C — GraphQL verification of Scallop flash-loan
// entrypoints/types/objects before any fork execution. By SuiZero.
// Never guess an entrypoint: borrow/repay/getters/mint/redeem
// signatures, package version, shared objects, whale balance, and
// the pinned checkpoint are read live from Sui mainnet GraphQL.
// Run: node verify-scallop.mjs | tee graphql-verification.txt
import { PKG, VERSION, MARKET, WHALE, PIN } from './scallop.mjs';

const EP = 'https://graphql.mainnet.sui.io/graphql';
async function q(query, variables = {}) {
  const r = await fetch(EP, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ query, variables }),
  });
  const j = await r.json();
  if (j.errors) throw new Error(`GraphQL errors: ${JSON.stringify(j.errors).slice(0, 800)}`);
  return j.data;
}

console.log(`endpoint ${EP}`);
console.log(`verified at ${new Date().toISOString()}`);
const latest = await q('{ checkpoint { sequenceNumber timestamp epoch { epochId } } }');
console.log('latest checkpoint', JSON.stringify(latest.checkpoint));
const pin = await q(
  'query($n: UInt53!) { checkpoint(sequenceNumber: $n) { sequenceNumber timestamp epoch { epochId } } }',
  { n: PIN },
);
console.log(`pin ${PIN}`, JSON.stringify(pin.checkpoint));

for (const mod of ['flash_loan', 'reserve', 'mint', 'redeem']) {
  const d = await q(
    `query($a: SuiAddress!, $m: String!) {
       package(address: $a) { version module(name: $m) {
         functions(first: 50) { nodes { name isEntry visibility parameters { repr } return { repr } } }
       } } }`,
    { a: PKG, m: mod },
  );
  console.log(`package ${PKG} version ${d.package.version} module ${mod}`);
  for (const f of d.package.module.functions.nodes) {
    if (mod === 'reserve' && !/flash_loan/.test(f.name)) continue;
    if ((mod === 'mint' || mod === 'redeem') && f.name !== mod) continue;
    console.log(
      `  ${mod}::${f.name} entry=${f.isEntry} vis=${f.visibility}` +
      ` params= ${f.parameters.map((p) => p.repr).join(' , ')}` +
      ` returns= ${(f.return ?? []).map((p) => p.repr).join(' , ')}`,
    );
  }
}

for (const [label, addr] of [['version', VERSION], ['market', MARKET]]) {
  const o = await q(
    `query($a: SuiAddress!) { object(address: $a) {
       version digest owner { __typename }
       asMoveObject { contents { type { repr } } } } }`,
    { a: addr },
  );
  console.log(label, addr, JSON.stringify(o.object));
}
const whale = await q(
  'query($a: SuiAddress!) { address(address: $a) { balance(coinType: "0x2::sui::SUI") { totalBalance } } }',
  { a: WHALE },
);
console.log('whale', WHALE, JSON.stringify(whale.address));

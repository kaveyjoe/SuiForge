import { Transaction } from '/home/hatch/workspace/suiforge-proof-navi-withdraw/node_modules/@mysten/sui/dist/esm/transactions/index.js';
import { SuiGrpcClient } from '/home/hatch/workspace/suiforge-proof-navi-withdraw/node_modules/@mysten/sui/dist/esm/grpc/index.js';
const G='https://graphql.mainnet.sui.io/graphql';
async function gql(q){const r=await fetch(G,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({query:q})});return r.json();}
const PKG='0xb3e30ea20b048e468ec403bce5ae63769d7b3b3ff81dbed8e4a813167bbc0089';
const WHALE='0x3da9008becbe94a0e1e2971066bbb112c056ae0d48024a6be1f93340d68c0494';
const shared={clock:'0x6',storage:'0xbb4e2f4b6205c2e2a2db47aeb4f830796ec7c005f88537ee775986639bc442fe',pool:'0x96df0fce3c471489f4debaaa762cf960b3d97820bd1f3f025ff8190730e958c5',inc2:'0xf87a8acb8b81d14307894d12595541a73f19933f88e1326d5be349c7a6f7559c',inc3:'0x62982dad27fb10bb314b3384d5de8d2ac2d72ab2dbeae5d801dbdb9efa816c80'};
const refs={};
for(const [k,id] of Object.entries(shared)){
 const j=await gql(`query{ object(address:"${id}"){ version digest owner{ __typename ... on Shared{ initialSharedVersion } } } }`);
 console.log(k,JSON.stringify(j.data.object)); refs[k]={objectId:id,initialSharedVersion:j.data.object.owner.initialSharedVersion,mutable:k!=='clock'};
}
let j=await gql(`query{ address(address:"${WHALE}"){ objects(first:20, filter:{type:"0x2::coin::Coin<0x2::sui::SUI>"}){ nodes{ address version digest contents{ json } } } balance(coinType:"0x2::sui::SUI"){ totalBalance } } }`);
console.log('whale coins',JSON.stringify(j).slice(0,2000));
const coins=j.data.address.objects.nodes.map(n=>({objectId:n.address,version:n.version,digest:n.digest,balance:BigInt(n.contents.json.balance)})).sort((a,b)=>b.balance>a.balance?1:-1);
console.log('largest coin',coins[0].objectId,coins[0].balance.toString());
const tx=new Transaction(); tx.setSender(WHALE);
tx.setGasPayment([{objectId:coins[0].objectId,version:coins[0].version,digest:coins[0].digest}]);
tx.setGasBudget(50_000_000n); tx.setGasPrice(100n);
const amount=2_000_000_000n;
const [coin]=tx.splitCoins(tx.gas,[amount]);
tx.moveCall({target:`${PKG}::incentive_v3::entry_deposit`,typeArguments:['0x2::sui::SUI'],arguments:[
 tx.sharedObjectRef(refs.clock),tx.sharedObjectRef(refs.storage),tx.sharedObjectRef(refs.pool),
 tx.pure.u8(0),coin,tx.pure.u64(amount),tx.sharedObjectRef(refs.inc2),tx.sharedObjectRef(refs.inc3)]});
const bytes=await tx.build();
console.log('built',bytes.length);
const client=new SuiGrpcClient({network:'mainnet',baseUrl:'https://fullnode.mainnet.sui.io:443'});
const r=await client.transactionExecutionService.simulateTransaction({transaction:{bcs:{value:bytes}},readMask:{paths:['transaction.digest','transaction.effects','transaction.balance_changes','transaction.events']}});
const txr=r.response.transaction; console.log('dryrun digest',txr.digest); console.log('effects status',JSON.stringify(txr.effects?.status)); console.log('gasUsed',JSON.stringify(txr.effects?.gasUsed,(k,v)=>typeof v==='bigint'?String(v):v)); console.log('balanceChanges',JSON.stringify(txr.balanceChanges,(k,v)=>typeof v==='bigint'?String(v):v)); console.log('events',JSON.stringify((txr.events?.events??[]).map(e=>e.eventType)));
console.log('mainnet now',JSON.stringify((await gql('query{ checkpoint { sequenceNumber timestamp epoch { epochId } } }')).data));

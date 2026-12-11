// SuiForge aggregator-route retry — BENIGN swap only, fork only, no mainnet submission.
// Route 1 (default): Cetus AggregatorV2 cetus::swap_b2a (partner route that
//   previously crashed the fork engine silently twice, exit 13).
// Route 2 (arg "sdk", PASSING): official @cetusprotocol/aggregator-sdk@1.7.6
//   findRouters(providers=[CETUS],includePools=[pool]) + routerSwap ->
//   router::new_swap_context_v3 (0xffd4..84e9) -> cetus::swap (0x256b..35d1,
//   partner object) -> router::confirm_swap_v3. Quote is live, execution at pin,
//   slippage 5% absorbs pin/quote drift.
// Route "flash" retained but not run: stale AggregatorV2 flash entrypoints.
// IDs sourced 2026-12-11: aggregator pkg from @cetusprotocol/aggregator-sdk
// README contract table; signatures + object types/contents verified via
// Sui GraphQL (graphql.mainnet.sui.io); pool/config/partner from Wave7
// examples/cetus-swap.fork.js, re-verified on-chain this run.
import fs from 'node:fs';
import { createFork } from 'suiforge';
import { computeStamp, formatStamp } from 'suiforge/stamp';
import { Transaction } from '@mysten/sui/transactions';
const log=(...a)=>fs.writeSync(1,a.join(' ')+'\n');
const ROUTE=process.argv[2]||'swap_b2a';
const CHECKPOINT=354860000, PIN_TS='2026-12-11T17:33:44.047Z'; // epoch 1338, GraphQL
const AGG='0x3a7fa58adcd7ff474ca0330c93068b139f5263c0cf9c64e702f5c4b17996ff10'; // CetusAggregatorV2 mainnet
const POOL='0x51e883ba7c0b566a26cbc8a94cd33eb0abd418a77cc1e60ad22fd9b1f29cd2ab'; // Pool<USDC,SUI> fee500 tick10
const CONFIG='0xdaa46292632c3c4d8f31f23ea0f9b36a28ff3677e9684980e4438403a67a3d8f';
const PARTNER='0x639b5e433da31739e800cd085f356e64cae222966d0f1b11bd9dc76b322ff58b'; // "aggregator-default" ref_fee_rate=1
const USDC='0xdba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846e2f900e7::usdc::USDC';
const SUI='0x2::sui::SUI';
const WHALE='0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f';
const PORT=ROUTE==='sdk'?19285:ROUTE==='flash'?19283:19281;
log('route',ROUTE,'checkpoint',String(CHECKPOINT),'pinTs',PIN_TS,'agg',AGG);
let fork;
try{
 fork=await createFork({checkpoint:CHECKPOINT,port:PORT,dataDir:`.suiforge-agg-${ROUTE}/data`,whale:WHALE,seedAddresses:[WHALE],seedObjects:[POOL,CONFIG,PARTNER,'0x6']});
 const st=await fork.status(); log('fork status',JSON.stringify(st));
 const pid=st.pid; log('engine pid',String(pid));
 fork.phase('setup');
 const trader=await fork.ephemeral(2_000_000_000n);
 log('trader',trader.address);
 const bal=async()=>{log('balances SUI',(await fork.balance(trader.address,SUI)).toString(),'USDC',(await fork.balance(trader.address,USDC)).toString())};
 await bal();
 fork.phase('exploit');
 async function swap(amount){
  const tx=new Transaction();
  const [coinIn]=tx.splitCoins(tx.gas,[amount]);
  let out;
  if(ROUTE==='flash'){
   // flash_swap_b2a(config,pool,partner,amount,by_amount_in,clock)->(Coin<USDC>,receipt,ref_fee)
   const [usdcCoin,receipt]=tx.moveCall({target:`${AGG}::cetus::flash_swap_b2a`,typeArguments:[USDC,SUI],
     arguments:[tx.object(CONFIG),tx.object(POOL),tx.object(PARTNER),tx.pure.u64(amount),tx.pure.bool(true),tx.object('0x6')]});
   // repay_flash_swap_b2a(config,pool,partner,Coin<SUI>,receipt)->Coin<SUI> remainder
   const [rem]=tx.moveCall({target:`${AGG}::cetus::repay_flash_swap_b2a`,typeArguments:[USDC,SUI],
     arguments:[tx.object(CONFIG),tx.object(POOL),tx.object(PARTNER),coinIn,receipt]});
   tx.transferObjects([usdcCoin,rem],trader.address);
  } else if(ROUTE!=='sdk') {
   // swap_b2a(config,pool,&mut partner,Coin<SUI>,clock)->Coin<USDC>
   const [usdcCoin]=tx.moveCall({target:`${AGG}::cetus::swap_b2a`,typeArguments:[USDC,SUI],
     arguments:[tx.object(CONFIG),tx.object(POOL),tx.object(PARTNER),coinIn,tx.object('0x6')]});
   tx.transferObjects([usdcCoin],trader.address);
  }
  if(ROUTE==='sdk'){
   const {AggregatorClient}=await import('@cetusprotocol/aggregator-sdk');
   const BN=(await import('bn.js')).default;
   const client=new AggregatorClient({});
   const router=await client.findRouters({from:SUI,target:USDC,amount:new BN(amount.toString()),byAmountIn:true,providers:['CETUS'],includePools:[POOL]});
   log('router quote',JSON.stringify(router).slice(0,2500));
   if(!router) throw new Error('no router');
   const outCoin=await client.routerSwap({router,inputCoin:coinIn,slippage:0.05,txb:tx});
   tx.transferObjects([outCoin],trader.address);
   log('ptb',JSON.stringify(tx.getData(),(k,v)=>typeof v==='bigint'?String(v):v).slice(0,6000));
  }
  log('executing',ROUTE,'amountMist',amount.toString(),'enginePid',String(pid),'at',new Date().toISOString());
  const r=await trader.execute(tx,{minGasCoinTotal:amount+100_000_000n});
  log('digest',r.digest);
  log('effects',JSON.stringify(r.effects?.status??r.effects??'').slice(0,500));
  log('events',JSON.stringify(r.events??[]).slice(0,2000));
  log('balanceChanges',JSON.stringify(r.balanceChanges??[]).slice(0,1000));
  return r;
 }
 await swap(1_000_000_000n); await bal();
 await swap(500_000_000n); await bal();
 log('taint',JSON.stringify(fork.taint));
 const stamp=computeStamp(fork.taint,{pinTimestampMs:Date.parse(PIN_TS),judgedAtMs:Date.now()});
 log('STAMP',formatStamp(stamp)); log('stamp detail',JSON.stringify(stamp));
 log('RESULT PASS route='+ROUTE);
}catch(e){
 log('ERROR',String(e?.stack||e));
 // recovery probe: is engine alive / does fork still answer?
 try{const st=await Promise.race([fork.status(),new Promise((_,rej)=>setTimeout(()=>rej(new Error('status timeout 10s')),10000))]);log('recovery status OK',JSON.stringify(st))}catch(e2){log('recovery status FAIL',String(e2))}
 log('RESULT FAIL route='+ROUTE);
 process.exitCode=2;
}finally{
 if(fork) await Promise.race([fork.close().catch(e=>log('close error',String(e))),new Promise(r=>setTimeout(r,8000))]);
 log('closed/exiting code',String(process.exitCode??0));
}

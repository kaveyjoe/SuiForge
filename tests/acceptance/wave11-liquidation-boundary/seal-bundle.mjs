// Seal evidence bundle from the REAL run record produced by
// `suiforge test` in evidence-run/ (Wave 11C track D fence). By SuiZero.
import { generateKeyPairSync } from 'node:crypto';
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { bundleFromRunRecord, serializeEvidenceBundle } from 'suiforge/evidence';
import { readRunRecord } from 'suiforge/report';
const runsDir = new URL('./evidence-run/.suiforge/runs/', import.meta.url);
const files = readdirSync(runsDir).filter(f => f.endsWith('.json')).sort();
if (!files.length) throw new Error('no run record in evidence-run/.suiforge/runs');
const recPath = new URL(files[files.length - 1], runsDir);
console.log('run record:', recPath.pathname);
const rec = readRunRecord(recPath.pathname);
console.log('record id', rec.id, 'checkpoint', rec.checkpoint, 'forkedAt', rec.forkedAtCheckpoint,
  'stamp', rec.stamp?.color, 'engine', rec.engineVersion, rec.engineBinarySha256?.slice(0, 16),
  'journal', rec.journal?.length, 'taint', rec.taint?.length, 'tests', JSON.stringify(rec.tests?.map(t=>[t.name,t.ok])));
const { privateKey } = generateKeyPairSync('ed25519');
const pem = privateKey.export({ format: 'pem', type: 'pkcs8' });
const bundle = bundleFromRunRecord(rec, { signingKey: pem });
writeFileSync(new URL('./evidence-bundle.json', import.meta.url), serializeEvidenceBundle(bundle) + '\n');
const tampered = JSON.parse(serializeEvidenceBundle(bundle));
tampered.manifest.stamp.color = tampered.manifest.stamp.color === 'GREEN' ? 'YELLOW' : 'GREEN';
writeFileSync(new URL('./evidence-bundle.tampered.json', import.meta.url), JSON.stringify(tampered, null, 2) + '\n');
console.log('bundleId', bundle.bundleId);
console.log('stamp', bundle.manifest.stamp.color, '| signer fingerprint', bundle.signature?.fingerprint ?? bundle.manifest.signature?.fingerprint ?? '(see bundle)');
console.log('wrote evidence-bundle.json + evidence-bundle.tampered.json (stamp-flipped)');

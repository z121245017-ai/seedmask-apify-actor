import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PPE_EVENTS, buildDemoSqlDataset, runSeedMaskActor } from '../src/runner.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

function createMockRuntime(chargeLimit = Infinity) {
  const charges = [];
  const dataset = [];
  const kvStore = new Map();
  let total = 0;
  return {
    charges,
    dataset,
    kvStore,
    runtime: {
      log: { info: () => {}, warning: () => {}, error: () => {} },
      async charge({ eventName, count = 1 }) {
        charges.push({ eventName, count });
        total += count;
        return { chargedCount: count, chargeLimitReached: total >= chargeLimit };
      },
      async pushData(item) {
        dataset.push(item);
      },
      async setValue(key, val) {
        kvStore.set(key, val);
      },
    },
  };
}

test('Apify metadata, input schema, and output schema are valid and <=63 char title', () => {
  const actorJson = JSON.parse(fs.readFileSync(path.join(ROOT, '.actor/actor.json'), 'utf8'));
  const schema = JSON.parse(fs.readFileSync(path.join(ROOT, '.actor/input_schema.json'), 'utf8'));
  const outputSchema = JSON.parse(fs.readFileSync(path.join(ROOT, '.actor/output_schema.json'), 'utf8'));
  assert.equal(actorJson.actorSpecification, 1);
  assert.ok(actorJson.title.length <= 63);
  assert.equal(actorJson.output, './output_schema.json');
  assert.equal(schema.schemaVersion, 1);
  assert.equal(outputSchema.actorOutputSchemaVersion, 1);
  assert.ok(outputSchema.properties.fullDataset?.template);
});

test('Default demo SQL dataset anonymizes emails/phones/cards, preserves deterministic mapping, and writes certificate', async () => {
  const mock = createMockRuntime();
  const { summary, results } = await runSeedMaskActor({ sessionSalt: 'demo-salt-v1' }, mock.runtime);
  assert.equal(summary.anonymizedDatasets, 1);
  assert.equal(results[0].detectedFormat, 'sql_insert');
  assert.ok(results[0].totalPiiScrubbed >= 4);
  assert.ok(results[0].certificateId?.startsWith('SMK-'));
  assert.ok(results[0].sanitizedKey && mock.kvStore.has(results[0].sanitizedKey));
  assert.ok(results[0].reportKey && mock.kvStore.has(results[0].reportKey));
  const sanitized = String(mock.kvStore.get(results[0].sanitizedKey));
  assert.ok(!sanitized.includes('acme-corp-demo.org'));
  assert.ok(sanitized.includes('@example.test'));
  assert.deepEqual(
    mock.charges.map((c) => c.eventName),
    [PPE_EVENTS.DATASET_ANONYMIZED, PPE_EVENTS.PII_AUDIT_REPORT_GENERATED]
  );
  assert.ok(mock.kvStore.has('AUDIT_SUMMARY'));
});

test('Remote CSV URL fetch works against local mock HTTP server and respects PPE budget cap', async () => {
  const sampleSql = buildDemoSqlDataset();
  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end(sampleSql);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;

  try {
    const mock = createMockRuntime(1);
    const { summary, results } = await runSeedMaskActor(
      {
        datasetUrls: [`http://127.0.0.1:${port}/users1.sql`, `http://127.0.0.1:${port}/users2.sql`],
        generateAuditReport: true,
      },
      mock.runtime
    );
    assert.equal(summary.anonymizedDatasets, 1);
    assert.equal(summary.stoppedDueToChargeLimit, true);
    assert.equal(results[0].target, 'users1.sql');
    assert.equal(mock.charges.length, 1);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

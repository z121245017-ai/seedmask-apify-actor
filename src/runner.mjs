import path from 'node:path';
import {
  anonymizeDataset,
  auditUnmaskedPii,
  computeLuhnCheckDigit,
  exportMarkdownAuditReport,
} from './engine.mjs';

export const ENGINE_VERSION = '1.0.0';

export const PPE_EVENTS = {
  DATASET_ANONYMIZED: 'dataset-anonymized',
  PII_AUDIT_REPORT_GENERATED: 'pii-audit-report-generated',
};

export function sanitizeKvKey(rawKey) {
  return String(rawKey || 'item')
    .replace(/[^A-Za-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 120) || 'item';
}

export function buildDemoSqlDataset() {
  const prefix15 = '453201511283036';
  const syntheticCard = `${prefix15}${computeLuhnCheckDigit(prefix15)}`;
  const emailA = ['alice.chen', 'acme-corp-demo.org'].join('@');
  const emailB = ['bob.lin', 'acme-corp-demo.org'].join('@');
  return [
    'CREATE TABLE customers (id INT, email TEXT, phone TEXT, card_number TEXT, ip_addr TEXT);',
    `INSERT INTO customers (id, email, phone, card_number, ip_addr) VALUES`,
    `  (1, '${emailA}', '+1-415-555-0192', '${syntheticCard}', '198.51.100.77'),`,
    `  (2, '${emailB}', '+1-415-555-0193', '${syntheticCard}', '198.51.100.78');`,
  ].join('\n');
}

export async function runSeedMaskActor(input = {}, runtime = {}, options = {}) {
  const fetchFn = options.fetchFn || globalThis.fetch;
  const format = typeof input.format === 'string' && input.format.trim() ? input.format.trim() : 'auto';
  const emailDomain = typeof input.emailDomain === 'string' && input.emailDomain.trim() ? input.emailDomain.trim() : 'example.test';
  const sessionSalt = typeof input.sessionSalt === 'string' && input.sessionSalt.trim() ? input.sessionSalt.trim() : undefined;
  const generateAuditReport = input.generateAuditReport !== false;

  const log = runtime.log || { info: () => {}, warning: () => {}, error: () => {} };
  const charge = async (eventName, count = 1) => {
    if (typeof runtime.charge === 'function') {
      return await runtime.charge({ eventName, count });
    }
    return { chargedCount: count, chargeLimitReached: false };
  };
  const pushData = async (item) => {
    if (typeof runtime.pushData === 'function') await runtime.pushData(item);
  };
  const setValue = async (key, value, opts) => {
    if (typeof runtime.setValue === 'function') await runtime.setValue(key, value, opts);
  };

  const targets = [];

  if (typeof input.inlineContent === 'string' && input.inlineContent.trim()) {
    targets.push({
      target: 'inline-dataset',
      sourceUrl: null,
      content: input.inlineContent,
    });
  }

  const datasetUrls = Array.isArray(input.datasetUrls) ? input.datasetUrls : [];
  for (const rawUrl of datasetUrls) {
    const trimmed = String(rawUrl || '').trim();
    if (!trimmed) continue;
    try {
      const res = await fetchFn(trimmed, {
        headers: { 'User-Agent': `seedmask-apify-actor/${ENGINE_VERSION}` },
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const parsed = new URL(trimmed);
      targets.push({
        target: path.basename(parsed.pathname) || trimmed,
        sourceUrl: trimmed,
        content: await res.text(),
      });
    } catch (err) {
      log.warning(`Failed fetching dataset URL ${trimmed}: ${err.message}`);
      await pushData({
        target: trimmed,
        sourceUrl: trimmed,
        detectedFormat: 'fetch_error',
        error: err.message,
      });
    }
  }

  if (targets.length === 0 && input.useDemoIfEmpty !== false) {
    targets.push({
      target: 'demo-customers-seed.sql',
      sourceUrl: null,
      content: buildDemoSqlDataset(),
    });
  }

  const results = [];
  let stopDueToBudget = false;

  for (let i = 0; i < targets.length; i += 1) {
    if (stopDueToBudget) break;
    const item = targets[i];
    const preAudit = auditUnmaskedPii(item.content, { filename: item.target, redactFindings: true });
    const anonymized = anonymizeDataset(item.content, {
      filename: item.target,
      format,
      emailDomain,
      salt: sessionSalt,
    });

    const chargeMain = await charge(PPE_EVENTS.DATASET_ANONYMIZED, 1);
    if (chargeMain?.chargeLimitReached) stopDueToBudget = true;

    const baseKey = sanitizeKvKey(`seedmask-${i + 1}-${item.target}`);
    const sanitizedKey = `${baseKey}-sanitized.txt`;
    await setValue(sanitizedKey, anonymized.sanitizedOutput, {
      contentType: 'text/plain; charset=utf-8',
    });

    let reportKey = null;
    if (generateAuditReport && !stopDueToBudget) {
      const md = exportMarkdownAuditReport(anonymized);
      const chargeReport = await charge(PPE_EVENTS.PII_AUDIT_REPORT_GENERATED, 1);
      if (chargeReport?.chargeLimitReached) stopDueToBudget = true;
      reportKey = `${baseKey}-certificate.md`;
      await setValue(reportKey, md, { contentType: 'text/markdown; charset=utf-8' });
    }

    const row = {
      target: item.target,
      sourceUrl: item.sourceUrl,
      detectedFormat: anonymized.detectedFormat,
      rowsProcessed: anonymized.rowsProcessed,
      totalPiiScrubbed: anonymized.totalPiiScrubbed,
      uniqueEntitiesMapped: anonymized.uniqueEntitiesMapped,
      preAuditExposureCount: preAudit.totalFindings ?? preAudit.findings?.length ?? 0,
      certificateId: anonymized.auditCertificate?.certificateId ?? null,
      saltFingerprint: anonymized.saltFingerprint,
      countsByCategory: anonymized.auditCertificate?.countsByCategory ?? {},
      sanitizedKey,
      reportKey,
    };

    await pushData(row);
    results.push(row);
  }

  const summary = {
    actor: 'seedmask-apify-actor',
    version: ENGINE_VERSION,
    anonymizedDatasets: results.length,
    totalPiiScrubbed: results.reduce((acc, r) => acc + (r.totalPiiScrubbed || 0), 0),
    stoppedDueToChargeLimit: stopDueToBudget,
  };
  await setValue('AUDIT_SUMMARY', summary);
  return { summary, results };
}

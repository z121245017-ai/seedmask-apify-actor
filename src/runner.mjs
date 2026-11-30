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
  const blockedEvents = new Set();
  const canCharge = async (eventName) =>
    !blockedEvents.has(eventName) && (!runtime.canCharge || await runtime.canCharge(eventName));
  const charge = async (eventName) => {
    if (!await canCharge(eventName)) return false;
    if (!runtime.charge) return true;

    const result = await runtime.charge({ eventName, count: 1 });
    for (const [event, remaining] of Object.entries(result.chargeableWithinLimit ?? {})) {
      if (remaining < 1) blockedEvents.add(event);
    }
    if (result.eventChargeLimitReached) blockedEvents.add(eventName);
    return result.chargedCount === 1;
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
    if (trimmed) targets.push({ sourceUrl: trimmed });
  }

  if (input.useDemoIfEmpty !== false) {
    targets.push({ target: 'demo-customers-seed.sql', sourceUrl: null, demo: true });
  }

  const results = [];
  let stopDueToBudget = false;

  for (const item of targets) {
    if (item.demo && results.length > 0) continue;
    if (!await canCharge(PPE_EVENTS.DATASET_ANONYMIZED)) {
      stopDueToBudget = true;
      break;
    }

    if (item.sourceUrl) {
      try {
        const res = await fetchFn(item.sourceUrl, {
          headers: { 'User-Agent': `seedmask-apify-actor/${ENGINE_VERSION}` },
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        item.target = path.basename(new URL(item.sourceUrl).pathname) || item.sourceUrl;
        item.content = await res.text();
      } catch (err) {
        log.warning(`Failed fetching dataset URL ${item.sourceUrl}: ${err.message}`);
        await pushData({
          target: item.sourceUrl,
          sourceUrl: item.sourceUrl,
          detectedFormat: 'fetch_error',
          error: err.message,
        });
        continue;
      }
    } else if (item.demo) {
      item.content = buildDemoSqlDataset();
    }
    const preAudit = auditUnmaskedPii(item.content, { filename: item.target, redactFindings: true });
    const anonymized = anonymizeDataset(item.content, {
      filename: item.target,
      format,
      emailDomain,
      salt: sessionSalt,
    });

    if (!await charge(PPE_EVENTS.DATASET_ANONYMIZED)) {
      stopDueToBudget = true;
      break;
    }

    const baseKey = sanitizeKvKey(`seedmask-${results.length + 1}-${item.target}`);
    const sanitizedKey = `${baseKey}-sanitized.txt`;
    await setValue(sanitizedKey, anonymized.sanitizedOutput, {
      contentType: 'text/plain; charset=utf-8',
    });

    let reportKey = null;
    if (generateAuditReport) {
      if (await charge(PPE_EVENTS.PII_AUDIT_REPORT_GENERATED)) {
        reportKey = `${baseKey}-certificate.md`;
        await setValue(reportKey, exportMarkdownAuditReport(anonymized), {
          contentType: 'text/markdown; charset=utf-8',
        });
      } else {
        stopDueToBudget = true;
      }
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

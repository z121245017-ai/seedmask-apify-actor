import { Actor, log } from 'apify';
import { runSeedMaskActor } from './runner.mjs';

await Actor.init();

try {
  const input = (await Actor.getInput()) || {};
  const { summary } = await runSeedMaskActor(input, {
    log,
    charge: async ({ eventName, count }) => {
      try {
        return await Actor.charge({ eventName, count });
      } catch (err) {
        log.warning(`PPE charge skipped for ${eventName}: ${err.message}`);
        return { chargedCount: 0, chargeLimitReached: false };
      }
    },
    pushData: (item) => Actor.pushData(item),
    setValue: (key, value, opts) => Actor.setValue(key, value, opts),
  });
  log.info('SeedMask Actor finished', summary);
} finally {
  await Actor.exit();
}

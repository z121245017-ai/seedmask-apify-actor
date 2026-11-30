import { Actor, log } from 'apify';
import { runSeedMaskActor } from './runner.mjs';

await Actor.main(async () => {
  const input = (await Actor.getInput()) || {};
  const charging = Actor.getChargingManager();
  const usesPpe = charging.getPricingInfo().isPayPerEvent;
  const { summary } = await runSeedMaskActor(input, {
    log,
    canCharge: (eventName) => !usesPpe || charging.calculateMaxEventChargeCountWithinLimit(eventName) >= 1,
    charge: ({ eventName, count }) => usesPpe
      ? Actor.charge({ eventName, count })
      : { chargedCount: count },
    pushData: (item) => Actor.pushData(item),
    setValue: (key, value, opts) => Actor.setValue(key, value, opts),
  });
  log.info('SeedMask Actor finished', summary);
});

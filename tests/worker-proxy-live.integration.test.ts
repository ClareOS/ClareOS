import { describe, expect, it } from 'vitest';
import { CloudflareApiClient } from '../src/worker/cloudflare-api';

const hasLiveCloudflareCreds = Boolean(
  process.env.CF_TEST_PRIMARY_TOKEN &&
    process.env.CF_TEST_PRIMARY_ACCOUNT_ID &&
    process.env.CF_TEST_PRIMARY_ZONE_ID &&
    process.env.CF_TEST_SECONDARY_TOKEN &&
    process.env.CF_TEST_SECONDARY_ACCOUNT_ID &&
    process.env.CF_TEST_SECONDARY_SCRIPT_NAME
);

describe.skipIf(!hasLiveCloudflareCreds)(
  'Live Two-Account Cloudflare Worker Proxy Integration (env-gated)',
  () => {
    it('verifies Primary Account zone + routes and Secondary Account workers.dev URL against real Cloudflare API v4', async () => {
      const cf = new CloudflareApiClient();
      const primaryToken = process.env.CF_TEST_PRIMARY_TOKEN!;
      const primaryAccountId = process.env.CF_TEST_PRIMARY_ACCOUNT_ID!;
      const primaryZoneId = process.env.CF_TEST_PRIMARY_ZONE_ID!;
      const secondaryToken = process.env.CF_TEST_SECONDARY_TOKEN!;
      const secondaryAccountId = process.env.CF_TEST_SECONDARY_ACCOUNT_ID!;
      const secondaryScriptName = process.env.CF_TEST_SECONDARY_SCRIPT_NAME!;

      const [primaryZones, primaryRoutes, secondarySubdomain, scriptSubdomain] = await Promise.all([
        cf.listZones(primaryToken, primaryAccountId),
        cf.listWorkerRoutes(primaryToken, primaryZoneId),
        cf.getAccountWorkersSubdomain(secondaryToken, secondaryAccountId),
        cf.getScriptSubdomain(secondaryToken, secondaryAccountId, secondaryScriptName),
      ]);

      expect(primaryZones.some((z) => z.id === primaryZoneId)).toBe(true);
      expect(Array.isArray(primaryRoutes)).toBe(true);
      expect(secondarySubdomain).toBeTruthy();

      if (scriptSubdomain.enabled && secondarySubdomain) {
        const liveUrl = `https://${secondaryScriptName}.${secondarySubdomain}.workers.dev`;
        const probe = await fetch(liveUrl, { method: 'GET' });
        expect(probe.status).toBeLessThan(500);
      }
    });
  }
);

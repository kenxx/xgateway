import { sync } from './release/metadata.mjs';
import { plan } from './release/plan.mjs';
import { publish } from './release/publish.mjs';

try {
  const command = process.argv[2];
  if (command === 'sync') await sync();
  else if (command === 'plan') await plan();
  else if (command === 'publish') await publish();
  else throw new Error('Usage: node scripts/release.mjs sync|plan|publish');
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}

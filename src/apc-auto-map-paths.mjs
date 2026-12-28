// One state-path seam shared by browser learning and browserless mapped-site consumers.
import path from 'node:path';
import { brokerStateRoot } from './apc-broker-binding.mjs';

export function autoMapStateDirectory({ env = process.env } = {}) {
  if (typeof env.APC_MAPPED_SITES_DIR === 'string' && env.APC_MAPPED_SITES_DIR) return env.APC_MAPPED_SITES_DIR;
  return path.join(brokerStateRoot({ env }), 'mapped-sites');
}

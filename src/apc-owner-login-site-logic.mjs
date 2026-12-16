// URLSEARCH1112 closure (11 Dec 2026; Advisor rulings 141-143): the owner's login-site logic, handed to the vault class by
// the LOCAL owner paths only. Loaded for its effect, by import() and not at start, by the viewer API (on its first owner
// route) and by the LOCAL owner (on its first delivered fill); a hosted process never loads it. src/apc-broker-vault.mjs imports none of these three modules itself: it is on the desktop server's closed
// list, whose inputs may not grow, and a build that does not import this file reads and writes no owner record.
import { installOwnerLoginSiteLogic } from './apc-broker-vault.mjs';
import { loginSite } from './pure/login-site-address.mjs';
import { viewerSignInHistory } from './apc-signin-links.mjs';
import { canonicalOrigin, canPromote, historyPromotion, officialField, proposalField, readSiteData, recordDay, writeSiteData, SITE_LIMIT } from './pure/owner-login-sites.mjs';

installOwnerLoginSiteLogic({ loginSite, viewerSignInHistory, canonicalOrigin, canPromote, historyPromotion, officialField, proposalField,
  readSiteData, recordDay, writeSiteData, SITE_LIMIT });

// COLDSTART (0.10.3): loaded with --import by the supervisor before owner.mjs, so the owner's whole module graph
// is compiled from (and into) the engine's private compile cache (src/owner-compile-cache.mjs).
import { enableOwnerCompileCache } from './owner-compile-cache.mjs';

enableOwnerCompileCache();

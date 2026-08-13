/**
 * dsh-guard — npm package entry.
 *
 * The implementation lives in standalone/guard.js (single self-contained file,
 * also shipped for drop-in use); this module re-exports it for bundle use.
 */
export { GuardedWebServer, GuardedWebServer as default, GuardConfigSchema, GuardState, hashPasswordSync, verifyPasswordSync, parseCidr } from "../standalone/guard.js";

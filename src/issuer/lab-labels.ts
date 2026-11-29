import { readFileSync } from 'node:fs';
import path from 'node:path';
import { ROOT_DIR } from '../config.js';

interface Display { locale: string; name: string }
interface SnapshotConfig { id: string; name: string; displays?: Display[]; fields: Array<{ name: string; label: string; displays?: Display[] }> }

/** Attestation key → the configuration of the external issuer whose names and labels the local issuer reuses, so both issuers' credentials look the same in a wallet. */
const BY_ATTESTATION: Record<string, string> = { pid: 'eu.europa.ec.eudi.pid_mdoc', mdl: 'org.iso.18013.5.1.mDL', birth_certificate: 'eu.europa.ec.eudi.birth_certificate_vc_sd_jwt' };

let snapshot: SnapshotConfig[] | undefined;
const configs = (): SnapshotConfig[] => {
  if (!snapshot) {
    try { snapshot = (JSON.parse(readFileSync(path.join(ROOT_DIR, 'config', 'portal', 'lab-configurations.json'), 'utf8')) as { configurations: SnapshotConfig[] }).configurations; } catch { snapshot = []; }
  }
  return snapshot;
};
const confOf = (attestation: string) => configs().find((c) => c.id === BY_ATTESTATION[attestation]);
const exact = (list: Display[] | undefined, locale: string) => list?.find((d) => d.locale.toLowerCase().startsWith(locale))?.name;
const english = (list: Display[] | undefined) => exact(list, 'en');

const humanize = (name: string) => { const s = name.replace(/[_-]+/g, ' ').trim(); return s.charAt(0).toUpperCase() + s.slice(1); };

/** Name of the credential: the external issuer's name in the languages it has, else our own translation, else the external one in English. */
export function credentialName(attestation: string, locale: string, own: string): string {
  const c = confOf(attestation);
  const ownDefined = !!own && !own.startsWith('att.');
  return exact(c?.displays, locale) ?? (ownDefined && locale !== 'en' ? own : undefined) ?? english(c?.displays) ?? (ownDefined ? own : humanize(attestation));
}

/** Label of a claim, the same rule; never a raw translation key. */
export function claimLabel(attestation: string, claim: string, locale: string, own: string): string {
  const f = confOf(attestation)?.fields.find((x) => x.name === claim);
  const ownDefined = !!own && !own.startsWith('claim.');
  return exact(f?.displays, locale) ?? (ownDefined && locale !== 'en' ? own : undefined) ?? english(f?.displays) ?? (ownDefined ? own : humanize(claim));
}

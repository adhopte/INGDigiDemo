import request from 'supertest';
import { SignJWT, exportJWK, generateKeyPair } from 'jose';
import { Decoder, Tag } from 'cbor-x';
import { describe, expect, it } from 'vitest';
import { createApp } from '../src/app.js';
import { PRE_AUTH_GRANT } from '../src/issuer/local/service.js';
import { createServices } from '../src/services.js';
import { testConfig } from './helpers.js';

const dec = new Decoder({ useRecords: false, mapsAsObjects: false });

async function setup(env: Record<string, string> = {}) {
  const cfg = testConfig({ MOCK_MODE: 'false', ISSUER_MODE: 'external', ISSUER_API_BASE_URL: 'https://issuer.sigma.prep.smartid.nuagein.io', ISSUER_PORTAL_SOURCE: 'local', ...env });
  const svc = await createServices(cfg, (async () => new Response('{}', { status: 200 })) as unknown as typeof fetch);
  return { app: createApp(cfg, svc), svc, cfg };
}

describe('issuance workspace on the LOCAL issuer (temporary, while the external issuer is under maintenance)', () => {
  it('serves presets and configurations itself, in the visitor\'s language', async () => {
    const { app } = await setup();
    expect((await request(app).get('/demo-issuer')).text).toContain('id="lab-root"');
    const presets = (await request(app).get('/demo-issuer/lab/api/presets')).body.presets;
    expect(presets.map((p: any) => p.name)).toEqual(['Alex Morgan', 'Éléonore Lefèvre', 'Sahy Rabari']);
    const en = (await request(app).get('/demo-issuer/lab/api/configurations?locale=en')).body.configurations;
    expect(en.map((c: any) => c.id).sort()).toEqual(['eu.europa.ec.eudi.birth_certificate_vc_sd_jwt', 'eu.europa.ec.eudi.pid_mdoc', 'org.iso.18013.5.1.mDL']);
    const fr = (await request(app).get('/demo-issuer/lab/api/configurations?locale=fr')).body.configurations;
    expect(fr.find((c: any) => c.id === 'eu.europa.ec.eudi.pid_mdoc').fields.find((f: any) => f.name === 'family_name').label).toBe('Nom');
  });

  it('one case = one pre-authorised offer with a 6-digit code for PID (mdoc), driving licence (mdoc) and birth certificate (SD-JWT); the wallet redeems each with the same token', async () => {
    const { app, svc } = await setup();
    const alex = (await request(app).get('/demo-issuer/lab/api/presets')).body.presets[0];
    const res = await request(app).post('/demo-issuer/lab/api/cases').send({
      identity: alex.identity,
      credentials: alex.credentials.map((c: any) => ({ credentialConfigurationId: c.credentialConfigurationId, attributes: c.attributes, ...(c.portraitFromIdentity ? { portraitFromIdentity: true } : {}) })),
    });
    expect(res.status).toBe(201);
    const rec = res.body.case;
    expect(rec.identifier).toMatch(/^local-[0-9a-f]{24}$/);
    expect(rec.offer.tx_code).toMatch(/^\d{6}$/);
    expect(rec.offer.uri).toMatch(/^openid-credential-offer:\/\//);
    expect(Buffer.from(rec.offer.qr_code, 'base64').subarray(1, 4).toString()).toBe('PNG');
    expect(rec.credentials).toHaveLength(3);
    const offer = JSON.parse(decodeURIComponent(rec.offer.uri.split('credential_offer=')[1]));
    expect(offer.credential_issuer).toBe(svc.local.issuerUrl);
    expect(offer.credential_configuration_ids).toEqual(['demo_pid_mdoc', 'demo_mdl_mdoc', 'demo_birth_certificate']);
    const grant = offer.grants[PRE_AUTH_GRANT];
    expect(grant.tx_code).toMatchObject({ input_mode: 'numeric', length: 6 });
    // the wallet: token (with the code), then one credential request per configuration
    await expect(svc.local.exchangePreAuthorizedCode({ grant_type: PRE_AUTH_GRANT, 'pre-authorized_code': grant['pre-authorized_code'], tx_code: '000000' === rec.offer.tx_code ? '111111' : '000000' })).rejects.toThrow(/tx_code/);
    const token = await svc.local.exchangePreAuthorizedCode({ grant_type: PRE_AUTH_GRANT, 'pre-authorized_code': grant['pre-authorized_code'], tx_code: rec.offer.tx_code });
    const get = async (configId: string) => {
      const kp = await generateKeyPair('ES256', { extractable: true });
      const proof = await new SignJWT({ nonce: svc.local.newNonce() }).setProtectedHeader({ alg: 'ES256', typ: 'openid4vci-proof+jwt', jwk: await exportJWK(kp.publicKey) }).setAudience(svc.local.issuerUrl).setIssuedAt().sign(kp.privateKey);
      return (await svc.local.issueCredential(token.access_token, { credential_configuration_id: configId, proofs: { jwt: [proof] } })).credentials[0]!.credential;
    };
    const elements = (b64: string, ns: string) => Object.fromEntries(((dec.decode(Buffer.from(b64, 'base64url')) as Map<string, any>).get('nameSpaces') as Map<string, Tag[]>).get(ns)!.map((t) => { const m = dec.decode(t.value) as Map<string, any>; return [m.get('elementIdentifier'), m.get('elementValue')]; }));
    const pid = elements(await get('demo_pid_mdoc'), 'eu.europa.ec.eudi.pid.1');
    expect(pid).toMatchObject({ family_name: 'Morgan', given_name: 'Alex', nationality: ['PL'], issuing_country: 'PL' });
    expect(pid.age_over_18).toBeUndefined(); // only what the workspace holds, like the external issuer
    expect(pid.portrait).toBeInstanceOf(Uint8Array); // the portrait as bytes
    expect(pid.birth_date).toBeInstanceOf(Tag);
    const mdl = elements(await get('demo_mdl_mdoc'), 'org.iso.18013.5.1');
    expect(mdl).toMatchObject({ family_name: 'Morgan', document_number: 'AA12345', un_distinguishing_sign: 'PL', height: 178, driving_privileges: 'B' }); // as entered, like at the external issuer
    expect(mdl.age_over_21).toBeUndefined();
    const bc = await get('demo_birth_certificate');
    const disclosed = Object.fromEntries(bc.split('~').slice(1, -1).map((d) => { const a = JSON.parse(Buffer.from(d, 'base64url').toString()); return [a[1], a[2]]; }));
    expect(disclosed).toMatchObject({ birth_record_reference: 'AA123456789', family_name: 'Morgan', birth_city: 'Łódź' });
    await expect(get('demo_birth_certificate')).rejects.toThrow(); // used up once all three were issued
    // diagnostics and a fresh offer for the same case
    expect((await request(app).get(`/demo-issuer/lab/api/cases/${rec.identifier}`)).body.case.credentials[1].attributes.document_number).toBe('AA12345');
    const again = await request(app).post(`/demo-issuer/lab/api/cases/${rec.identifier}/offer`);
    expect(again.status).toBe(200);
    expect(again.body.case.offer.uri).not.toBe(rec.offer.uri);
    expect((await request(app).get('/demo-issuer/lab/api/cases/local-unknown')).status).toBe(404);
  });

  it('refuses a credential it does not issue', async () => {
    const { app } = await setup();
    const r = await request(app).post('/demo-issuer/lab/api/cases').send({ identity: { given_name: 'A' }, credentials: [{ credentialConfigurationId: 'eu.europa.ec.eudi.pid_mdoc_emrtd', attributes: {} }] });
    expect(r.status).toBe(422);
  });

  it('the issuer is chosen per offer: IN Groupe issuer (its data API) or the local issuer', async () => {
    const SOR = 'https://issuer-mock.example.test/mock-sor';
    const seen: string[] = [];
    const cfg = testConfig({ MOCK_MODE: 'false', ISSUER_MODE: 'external', ISSUER_API_BASE_URL: 'https://issuer.example.test', ISSUER_SOR_API_BASE: SOR, ISSUER_PORTAL_SOURCE: 'sigma' });
    const svc = await createServices(cfg, (async (url: string, init?: RequestInit) => {
      seen.push(`${init?.method ?? 'GET'} ${url}`);
      if (url.endsWith('/api/cases')) return new Response(JSON.stringify({ case: { identifier: 'mock-1', credentials: [], offer: { uri: 'openid-credential-offer://?x', tx_code: '123456' } } }), { status: 201 });
      if (url.endsWith('/api/cases/mock-1')) return new Response(JSON.stringify({ case: { identifier: 'mock-1' } }));
      return new Response('{}');
    }) as unknown as typeof fetch);
    const app = createApp(cfg, svc);
    const page = (await request(app).get('/demo-issuer')).text;
    expect(page).toContain('data-issuers="[&#34;ingroupe&#34;,&#34;local&#34;]"');
    expect(page).toContain('data-default-issuer="ingroupe"'); // the IN Groupe issuer is preselected
    expect(page).toContain('IN Groupe issuer');
    const body = { identity: { given_name: 'A', family_name: 'B', birth_date: '1990-01-01' }, credentials: [{ credentialConfigurationId: 'eu.europa.ec.eudi.birth_certificate_vc_sd_jwt', attributes: { birth_record_reference: 'X1' } }] };
    // no choice / IN Groupe: the external issuer's data API
    expect((await request(app).post('/demo-issuer/lab/api/cases').send(body)).body.case.identifier).toBe('mock-1');
    expect((await request(app).post('/demo-issuer/lab/api/cases').send({ ...body, issuer: 'ingroupe' })).status).toBe(201);
    expect(seen.filter((s) => s.startsWith('POST') && s.endsWith('/api/cases'))).toHaveLength(2);
    // local: our own issuer, nothing sent to the external one
    const before = seen.length;
    const local = await request(app).post('/demo-issuer/lab/api/cases').send({ ...body, issuer: 'local' });
    expect(local.status).toBe(201);
    expect(local.body.case.identifier).toMatch(/^local-/);
    expect(local.body.case.offer.tx_code).toMatch(/^\d{6}$/);
    expect(seen.length).toBe(before);
    // the case is found at the backend that made it
    expect((await request(app).get(`/demo-issuer/lab/api/cases/${local.body.case.identifier}`)).body.case.identifier).toBe(local.body.case.identifier);
    expect((await request(app).post(`/demo-issuer/lab/api/cases/${local.body.case.identifier}/offer`)).status).toBe(200);
    expect((await request(app).get('/demo-issuer/lab/api/cases/mock-1')).body.case.identifier).toBe('mock-1');
    expect((await request(app).post('/demo-issuer/lab/api/cases').send({ ...body, issuer: 'elsewhere' })).status).toBe(422);
    // ISSUER_PORTAL_SOURCE=local only changes the preselection
    const pre = testConfig({ MOCK_MODE: 'false', ISSUER_MODE: 'external', ISSUER_API_BASE_URL: 'https://issuer.example.test', ISSUER_SOR_API_BASE: SOR, ISSUER_PORTAL_SOURCE: 'local' });
    expect((await request(createApp(pre, await createServices(pre, (async () => new Response('{}')) as unknown as typeof fetch))).get('/demo-issuer')).text).toContain('data-default-issuer="local"');
  });
});

describe('the local issuer\'s credentials look like the external issuer\'s', () => {
  it('names and claim labels come from the external issuer (never a raw translation key)', async () => {
    const { svc } = await setup();
    const c = (svc.local.metadata() as any).credential_configurations_supported;
    const name = (id: string, loc = 'en') => c[id].display.find((d: any) => d.locale === loc).name;
    expect(name('demo_mdl_mdoc')).toBe('Mobile Driving Licence');
    expect(name('demo_pid_mdoc')).toBe('Digital Identity');
    expect(name('demo_mdl_mdoc', 'fr')).toBe('Permis de conduire mobile');
    const label = (id: string, el: string, loc = 'en') => c[id].credential_metadata.claims.find((x: any) => x.path.at(-1) === el).display.find((d: any) => d.locale === loc).name;
    expect(label('demo_mdl_mdoc', 'height')).toBe('Height (cm)');
    expect(label('demo_mdl_mdoc', 'document_number')).toBe('Licence number');
    expect(label('demo_mdl_mdoc', 'driving_privileges')).toBe('Driving privileges');
    expect(label('demo_mdl_mdoc', 'driving_privileges', 'fr')).toBe('Catégories');
    for (const cfg of Object.values(c) as any[]) for (const claim of cfg.credential_metadata.claims) for (const d of claim.display) expect(d.name, `${cfg.scope} ${claim.path.join('/')}`).not.toMatch(/^claim\./);
  });
});

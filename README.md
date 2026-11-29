# IN Groupe – EU Wallet Relying Party Playground

A demo dashboard with four relying parties (RPs) for the **IN Groupe SIGMA** EU Digital Identity Wallet implementation, plus a built-in **OpenID4VCI issuer**. Everything speaks the real wallet protocols directly:

| Role | Protocol | Where |
|---|---|---|
| Verifier (all four RPs) | **OpenID4VP** – signed request object (JAR), DCQL or Presentation Exchange, `direct_post` / `direct_post.jwt`, SD-JWT VC with key binding | `src/verifier/` |
| Issuer (local demo issuer) | **OpenID4VCI** – credential offer, pre-authorised code (optional `tx_code`), nonce-bound JWT proof, SD-JWT VC (`dc+sd-jwt`, ES256) | `src/issuer/local/` |
| Issuer (external) | adapter to your Issuer backend, chosen by configuration | `src/issuer/external.ts` |

| Path | Site | What it does |
|---|---|---|
| `/` | **EU Wallet Demo Dashboard** (IN Groupe branding) | entry point, mode indicators, links |
| `/bank` | **Demo Bank** (typical European bank look) | **New customer:** KYC with any PID → account opened → download the **account attestation** (the payment attestation is not offered on this path). **Existing customer:** sign in with the **bank account attestation** (no PID needed): only this sign-in can get the **payment attestation**, built from its name + account number (QR or deeplink) |
| `/eshop` | **Demo eShop** (generic e-commerce, standalone) | cart → "Pay with EU Wallet" → verifies the **payment attestation** issued by the bank → order confirmation. Age proof shown as "Coming soon". |
| `/university` | **Demo University** | requires **PID + birth certificate** (one combined request with `MULTI_CREDENTIAL=true`, else two in a row), cross-checks both describe the same person, pre-filled enrolment form → student number |
| `/electricity` | **Demo Power Co** | PID → access to the customer account |
| `/health` | **Demo Health** | **PID** sign-in → **Health ID** attestation derived from the PID; **Health ID** sign-in → **EHIC** attestation derived from the Health ID |
| `/insurance` | **Demo Insure** | sign in with the **EHIC** → cover status and claims |
| `/jobs` | **Demo Jobs** (job portal) | **account created / signed in with the PID** → *My CV*: profile (from the PID), optional CV document, and the **higher education diploma** attestation, which once verified is added to the CV as a verified education entry → apply with that CV (check against the job's EQF level) |
| `/rental` | **Demo Drive** (car rental) | **mobile driving licence (mDL)** from the SIGMA issuer → licence checks (valid, held ≥ 1 year, driver ≥ 21) → pick a car → **pay with the payment attestation** issued by the bank (a warning asks for confirmation when the account holder differs from the licence holder; demo, nothing charged) |
| `/demo-issuer` | Demo issuer console | create credential offers for a **demo PID** / **birth certificate** for a real wallet |

Languages: **English, Français, Español, Nederlands, Deutsch, Dansk, Malti, Svenska** (switcher on every page, `?lang=xx`, cookie, `Accept-Language`).
Responsive (phone → desktop), WCAG 2.2 A/AA oriented, no inline scripts/styles (strict CSP).

> **Demo only.** Fictitious data. The local issuer's credentials are not real PIDs and must never be accepted by production services.

## How it fits together

```
 Browser ── / /bank /eshop /university /electricity ──► RP pages (Express + EJS)
    │                                                    │ create transaction
    │  QR / openid4vp:// deeplink                        ▼
    ▼                                         ┌────────────────────────┐
 EU Wallet ── GET|POST /vp/request/:id ─────► │ Verifier (OpenID4VP)    │  signed request object (x5c),
    │      ◄── JWT (DCQL, nonce, response_uri) │                         │  DCQL / PEX, client_metadata
    └──── POST /vp/response/:id (vp_token) ──► │ verify SD-JWT VC + KB   │  issuer trust, nonce, aud, sd_hash
                                               └────────────────────────┘
 EU Wallet ── GET /issuer/offers/:id, POST /issuer/token, /nonce, /credential ──► Local OpenID4VCI issuer
            (credential_offer_uri from the QR / openid-credential-offer:// deeplink)
```

*Mock mode* adds a **simulated wallet** (clearly flagged, yellow banner on every page). It is not a mock of the protocol: it redeems offers through the real issuer code, stores real SD-JWT credentials with a holder key, and builds real selective-disclosure presentations with key-binding JWTs that go through the same verifier code as a real wallet's response.

## Quick start

```bash
npm ci
cp .env.example .env      # MOCK_MODE=true: works without any wallet
npm run dev               # http://localhost:3000
```

Walk-through in mock mode (all in one browser, so the simulated wallet carries credentials from one site to the next):

1. **Bank** → "Open an account / Sign in" → "Open the simulated wallet" → *Add demo PID* → *Approve and share* → KYC result → account.
2. On the account page: **Get account attestation**, then **Get payment attestation** → *Receive in simulated wallet*.
3. **eShop** → add products → *Pay with EU Wallet* → simulated wallet → *Approve*: the payment attestation the bank just issued is verified.
4. **University** → *Start enrolment* → present PID, then birth certificate (add a demo one) → enrolment form.
5. **Power Co** → *Sign in with EU Wallet* → account access.

### Using a real wallet

1. Make the app reachable over **public HTTPS** (deploy to Render, or run a tunnel locally) and set `PUBLIC_BASE_URL`.
2. `MOCK_MODE=false`.
3. **Verifier identity** – wallets validate the request object's certificate. Set `VERIFIER_SIGNING_KEY_JWK` and `VERIFIER_CERT_CHAIN_PEM` (certificate whose SAN dNSName is your host, chained to a root the wallet trusts) – see *Verifier certificate (wallet trust)* below (`npm run gen:csr` / `npm run gen:verifier-cert`). Without them a self-signed demo certificate is generated at startup, which wallets do not trust.
4. **Trust the PID issuer** – `TRUSTED_ISSUERS=<IN Groupe Issuer URL>` (its keys are read from `<iss>/.well-known/jwt-vc-issuer`) and/or `TRUSTED_CA_PEM` for credentials that carry an `x5c` chain. The local demo issuer is always trusted.
5. Get test credentials: PID from the IN Groupe Issuer (or a demo PID from `/demo-issuer`), birth certificate from `/demo-issuer`, bank attestations from the bank page.

### SIGMA issuer connection

The catalogue of the SIGMA preprod issuer (`https://issuer.sigma.prep.smartid.nuagein.io/.well-known/openid-credential-issuer`) drives the configuration. It offers exactly three credentials:

| SIGMA configuration | Format | Type | Used by |
|---|---|---|---|
| `eu.europa.ec.eudi.pid_mdoc` (and `…pid_mdoc_emrtd`) | `mso_mdoc` | docType / namespace `eu.europa.ec.eudi.pid.1` | bank, university, electricity (the PID is **mdoc only**) |
| `eu.europa.ec.eudi.birth_certificate_vc_sd_jwt` | `dc+sd-jwt` | `vct` `urn:eudi:birth_certificate:1` | university |

With `ISSUER_MODE=external` (+ `ISSUER_API_BASE_URL`, optional `ISSUER_METADATA_URL`) the app reads this metadata live (cached 10 min), shows on the dashboard which attestation is issued by SIGMA and which is not, and uses SIGMA's own configuration ids. **The bank account and payment attestations are not offered by this issuer**, so they are issued by the local demo issuer (`ISSUER_FALLBACK_LOCAL=true`, the default) and the offer page says so. `tests/fixtures/sigma-issuer-metadata.json` is a snapshot; the test-suite checks that every claim each RP requests exists in that catalogue.

**Offer API (confirmed).** The SIGMA issuer exposes `POST <issuer>/offer` (the "oid-vci-adapter" API used by the *WalletTester* portal, https://github.com/adhopte/WalletTester); on the preprod issuer it needs no authentication. Request: `{ identifier, businessId (uuid), walletIdentifier?, authorization_details: [{ type: "openid_credential", credential_configuration_id, credential_identifiers? }] }`. Reply: `{ uri (openid-credential-offer://?credential_offer=… , pre-authorised code), qr_code (base64 JPEG), tx_code (6 digits), authorization_code }`. The `/demo-issuer` console creates such offers for **sample users** (`externalUsers` in `config/rps.json`: PID `user-001…003`, birth certificate `user-bc-sd-jwt-001/002`) and shows the 6-digit code the wallet asks for.

Two things to know about this API:
* **Admin console (mock authentic-source check).** `/demo-issuer/admin` (user `admin`, password `Admin123`, override with `ADMIN_PASSWORD`). The SIGMA issuer issues only what its own record store holds, and that store cannot be written or repointed from here. So the admin types a person's attributes and the app **matches** them (case/accent-insensitive; empty fields ignored) against the issuer's records (`GET <issuer>/api/in-person-portal-sor/<use case>/sor/`, publicly readable; the saved copy in `config/portal/` is used when it cannot be reached). One match → the SIGMA offer for that record is created; several → pick one; none → "no record in the authentic source" with the list of available records. In mock mode the typed values are issued by the local demo issuer instead.
* **HAIP wallets and the local issuer (bank account / payment attestations).** The metadata declares `key_attestations_required` (an empty object: required, no minimum key-storage / user-authentication level, exactly as the SIGMA birth-certificate configuration does) on every `jwt` proof type, which HAIP wallets insist on (`jwt proof must contain 'key_attestations_required'` otherwise). Proofs may carry a `key_attestation` header: it must be a well-formed, unexpired `keyattestation+jwt` whose `attested_keys` contain the proof key (the proof key defaults to the first attested key when no `jwk` header is present) and whose signature verifies against its own `x5c` certificate. The wallet provider's trust chain is **not** evaluated (demo issuer), and plain `jwk` proofs are still accepted for the simulated wallet. **Credential response encryption:** the metadata declares `credential_response_encryption` (`ECDH-ES` / `RSA-OAEP-256`, `A128GCM` / `A256GCM`, not mandatory). A Credential Request carrying `credential_response_encryption` gets (1.0 form `{ jwk: {…, alg}, enc }`; the drafts' top-level `alg` is accepted too, and the two must agree) a compact JWE (`application/jwt`) addressed to that key; invalid parameters are refused with `invalid_encryption_parameters` *before* anything is issued (the offer is not consumed). Without the parameter the response stays plain JSON. **Credential request encryption:** a HAIP wallet requires it to be declared whenever response encryption is. The metadata publishes the same kinds of key as the SIGMA issuer, in its order — RSA-OAEP-256 (4096-bit), ECDH-ES P-384 — plus ECDH-ES P-256 (`credential_request_encryption.jwks`, private halves in memory, regenerated at every start); a Credential Request sent as a compact JWE (`Content-Type: application/jwt`) is decrypted, anything else still works as JSON. Not mandatory (`encryption_required: false`). **DPoP and wallet attestation:** the authorization-server metadata advertises `dpop_signing_alg_values_supported` and the client-attestation algorithms like the SIGMA issuer. A token request carrying a `DPoP` proof (RFC 9449: `typ dpop+jwt`, ES256/RS256/RS384/RS512, `htm`/`htu`/`iat`/`jti` checked, replay-protected) gets a DPoP-bound token (`token_type: DPoP`); the credential request must then use `Authorization: DPoP <token>` plus a proof with `ath` made with the same key. Without a `DPoP` header the token stays Bearer (simulated wallet). Wallet-attestation headers are accepted but not verified (demo issuer). **Proof types:** like the SIGMA issuer, every credential offers both `jwt` and `attestation` proofs, each with `key_attestations_required`. An `attestation` proof (`proofs: { attestation: [<key attestation JWT>] }`) must carry a `nonce` claim holding a current, unused `c_nonce` of this issuer; the credential is bound to the first attested key. `tests/haip-flow.test.ts` runs a whole HAIP wallet sequence (wallet-attestation headers, DPoP, nonce, key attestation, encrypted request, encrypted response) against the issuer. **Batch issuance:** the metadata declares `batch_credential_issuance: { batch_size: 10 }` (a HAIP wallet otherwise fails with `IssuerDoesNotSupportBatchIssuance`). A request with several `jwt` proofs (all sharing one c_nonce, which is consumed only after every proof passed) or an `attestation` proof listing several keys returns one credential per key in `credentials`, each bound to its own key; more than 10, or any bad proof, is refused and nothing is used up. When a proof header names no key, the attested key whose signature verifies is used. **Reuse policy:** the metadata also declares the SIGMA issuer's `credential_reuse_policy` (`arf_annex_ii`: per-relying-party, rotating batch of 5, reissue when 2 copies are unused) — without it a wallet treats each copy as single-use and the second presentation of the same attestation fails with `NoMatchingDocumentsException`. `/vp/diagnostics` shows how many credentials each issuance returned. Switch: `ISSUER_CREDENTIAL_REUSE=sigma` declares it; the default is `off` (set while the Android wallet's handling is investigated, so that restarts do not undo it); the admin page can flip it at runtime (forgotten at restart) to compare wallets without a redeploy. It only affects credentials downloaded afterwards. **Batch size switch:** `ISSUER_BATCH_SIZE` (1-10, default 10; the admin page can change it at runtime). 2-10 is declared in `batch_credential_issuance` and enforced; 1 means batch issuance is not declared (the specification only allows a declared batch of 2 or more) and a single proof is accepted. The issuance line in `/vp/diagnostics` shows the credential, the reuse-policy state and the batch limit. **x5c on issued credentials:** SIGMA's SD-JWT credentials carry the issuer certificate chain in the `x5c` header (HAIP requires it) and the Android wallet accepts those, while credentials with only a `kid` were not matched. The local issuer now puts `x5c` into every credential (plus `kid`; no `nbf`, like SIGMA's): a self-signed demo certificate for its host by default, or the chain in `ISSUER_CERT_CHAIN_PEM` (leaf = the signing key's certificate, e.g. issued by the SIGMA CA; keep the key with `ISSUER_SIGNING_KEY_JWK`). A self-signed certificate gives the header the shape wallets expect but is not in any wallet's trust list. **Restarts:** without `ISSUER_SIGNING_KEY_JWK` the issuer key (and its self-signed certificate) is regenerated at every start. A credential issued earlier still verifies in the demo mode (`TRUST_ANY_ISSUER`) through its own `x5c` certificate; in strict mode it needs a chain to a trusted CA. With a persistent key nothing changes at a restart. To check it on a real wallet: keep an attestation, restart the service (any deploy does), then present it again; `GET /issuer/.well-known/jwt-vc-issuer` shows the new key id after the restart.
* **Certificate request for the issuer (SIGMA CA).** `npm run gen:issuer-csr -- https://<host>/issuer [outDir]` creates a persistent ES256 signing key and a PKCS#10 request for it (CN = host, SAN dNSName = host **and** URI = the issuer URL, as SD-JWT VC §3.5 wants for `x5c`; key usage digitalSignature), plus `request-for-ca.txt`, the covering message; `--subject "CN=…,O=…,C=…"` sets the exact distinguished name when the CA (SIGMA PKI, the EUDI test CA, …) insists on particular fields, `--ca "name"` names it in the message. Output goes to `issuer-cert-out/` (git-ignored; `key-env.txt` holds the PRIVATE key). Steps: (1) set `ISSUER_SIGNING_KEY_JWK` from `key-env.txt` as a secret and redeploy (the certificate belongs to this key; credentials issued before stay bound to the old key); (2) send `csr.pem` + the message to the CA; (3) set `ISSUER_CERT_CHAIN_PEM` to the returned chain, leaf first, newlines as `\n`; new credentials then carry that chain in `x5c`. A test plays the CA end to end.
* **Mobile driving licence (mDL).** The SIGMA issuer now offers `org.iso.18013.5.1.mDL` (mdoc, namespace `org.iso.18013.5.1`). The issuer portal (`/demo-issuer`) lists its three sample records (`config/portal/mdl_claims.json`, a snapshot of the issuer's own data; the live list is `…/api/in-person-portal-sor/oid_mdl_uc1/sor/`) and creates a real SIGMA offer for the chosen one (`credential_configuration_id` `org.iso.18013.5.1.mDL`, credential id `driving-license`, wallet id `w-00x`); the admin console matches typed attributes against the same record store, like for the PID and the birth certificate. The driving licence is mdoc only, so it is not available in mock mode and the local demo issuer does not issue it.

* **Issuance workspace (`/demo-issuer`).** With the external issuer the issuer page is a three-step workspace modelled on the IN Groupe Person Portal: **1 Identity** (presets with portraits, or type a person and add a portrait), **2 Credentials** (Digital Identity, Mobile Driving Licence, Birth certificate: editable attributes per credential, duplicate / delete / add) and **3 Offer** (transaction code, *Open in wallet*, QR code, deep link, regenerate, diagnostics). It uses the issuer's data API (`<issuer-data-host>/api/presets`, `/api/configurations`, `POST /api/cases`, `POST /api/cases/<id>/offer`, no authentication): the person and the credentials are created as one *case* and the issuer returns one offer for all of them, filled from exactly that data (the issuer no longer reads the fixed sample records `user-pid-mdoc-001`… : offers made for those identifiers fail in the wallet). Our server only checks and forwards (`/demo-issuer/lab/api/*`). The API base is derived from `ISSUER_API_BASE_URL` (`issuer.<host>` → `issuer-mock.<host>/mock-sor`); set `ISSUER_SOR_API_BASE` to point elsewhere or to `off` to get the old sample-record portal back. The admin console (local mDL backup, reuse policy, batch size) is unchanged.
* **Student ID (Demo University).** After the enrolment (PID + birth certificate) the confirmation page offers a **Student ID attestation**: an SD-JWT VC of the EUDI sandbox rulebook `studentid_v1` (`vct urn:eudi:studentid:1`: `student_id`, `given_name`, `family_name`, `institution_name`, `institution_id`, `enrollment_status`, `valid_from`, `valid_until`, `issuance_date`, plus `study_programme`, `study_field_isced`, `faculty`, `academic_year`, `student_email`), issued by the local issuer (config id `demo_student_id`, valid for the academic year starting 1 October). A returning student uses *Sign in with Student ID* (no PID or birth certificate) to reach the **examination page** `/university/exams`, which shows the student card, checks the standing (status `active` and within `valid_until`) and lets the student register for demo exams. The status-list / revocation part of the rulebook is not implemented.
* **Diploma attestation and Demo Jobs.** A student signed in with the Student ID can download a **diploma attestation** at `/university/diploma` (the date of birth is an optional field, not validated, since the Student ID does not hold it): the schema of the EUDI sandbox catalogue entry `DC4EU-DE – Higher Education Diploma` v1.0.3, an SD-JWT VC `vct urn:dc4eu-de:hed:de:1` with `given_name`, `family_name`, `date_of_birth`, `diploma_title`, `institution_name`, `awarding_date`, `degree_level`, `eqf_level`, `programme_id`, `issuing_authority`, `issuing_country`, issued by the local issuer (`demo_diploma`). **Demo Jobs** (`/jobs`): the **account is created (and signed in) with the PID** (request: given name, family name, birth date, nationality). *My CV* (`/jobs/cv`) shows the profile verified with the PID, an optional CV document (PDF, Word or text up to 800 KB, kept in the browser session only and downloadable again) and the **education**: *Add a verified diploma* presents the diploma attestation through the wallet (family name, diploma title, institution, EQF level) and, once verified, adds it to the CV as a verified education entry (removable; no duplicates). *Apply* reviews the CV with its verified education against the vacancy's level (EQF or degree name) and sends the application; nothing is sent to an employer. There is no database: the account data lives in the session.
* **Health ID, EHIC, Demo Health and Demo Insure.** The credential formats follow the EUDI reference issuer (`https://issuer.eudiw.dev/.well-known/openid-credential-issuer`), each in both formats: **Health ID** `eu.europa.ec.eudi.hiid.1` (mdoc) / `urn:eu.europa.ec.eudi:hiid:1` (SD-JWT VC) and **EHIC** `eu.europa.ec.eudi.ehic.1` (mdoc: `social_security_pin`, `competent_institution`, `credential_holder`, `subject`, `document_id`, …) / `urn:eudi:ehic:1` (SD-JWT VC: `personal_administrative_number`, nested `issuing_authority` and `authentic_source`, `date_of_issuance`, `date_of_expiry`, `starting_date`, `ending_date`). **Health ID and EHIC are issued only as mdoc** (`demo_hiid_mdoc`, `demo_ehic_mdoc`: one wallet entry each, usable online with OpenID4VP and offline / in proximity with ISO 18013-5); Demo Health and Demo Insure request and verify the mdoc only (the SD-JWT variants of the EUDI reference issuer are not offered). The simulated wallet of the mock mode holds and presents mdoc credentials as well (a DeviceResponse signed over the session transcript), and our own issuer's current certificate is always trusted for mdoc, like for SD-JWT. The local issuer can offer both configurations in one offer (`demo_hiid` + `demo_hiid_mdoc`, `demo_ehic` + `demo_ehic_mdoc`; the wallet redeems each with the same token, which is used up when both were issued) and fills each format with its own element names. The holder's name travels as plain text in `subject` and `credential_holder`, and the date of birth as its own `date_of_birth` attribute (additions to the reference definition, so the insurer can greet the member). **Demo Health** (`/health`): signing in with the PID allows the Health ID (derived from the PID: its name and date of birth become the `matching_*` attributes); signing in with the Health ID allows the EHIC (derived from the Health ID, valid two years); the server refuses the other combinations. **Demo Insure** (`/insurance`) signs in with the EHIC and shows the cover (valid when today lies between `starting_date` and `ending_date`). The by-value (QR) requests ask for the mdoc; in mock mode the simulated wallet answers with the SD-JWT.
* **Issuer choice in the issuance workspace.** On the *Credentials* step of `/demo-issuer` a menu next to *Create offer* selects the backend per offer: **IN Groupe issuer** (the external issuer's data API: the case is created there and the offer comes from the external issuer) or **Local issuer** (our own issuer: the same page and the same pre-authorised code flow with a 6-digit transaction code, one offer for all the credentials of a person, redeemed credential by credential with the same token; PID and driving licence as **mdoc** `demo_pid_mdoc` / `demo_mdl_mdoc`, birth certificate as **SD-JWT VC** `demo_birth_certificate`). The offer page shows which issuer made the offer; regenerating and the diagnostics go to the same backend (local cases are recognised by their `local-` identifier). The menu only appears when both are available (live mode with the external issuer configured); `ISSUER_PORTAL_SOURCE=local` preselects the local issuer instead of the IN Groupe one, `ISSUER_PORTAL_SOURCE=samples` keeps the older page of sample records. Presets and fields of the local backend are snapshots of the external workspace (`config/portal/lab-presets.json`, `lab-configurations.json`); the credentials contain exactly the entered values (driving privileges stay `B`, as at the external issuer), the PID's nationality is the list the PID uses; the credential names and claim labels are the external issuer's, so both issuers' credentials look alike in a wallet. Locally issued credentials are signed by the local issuer (self-signed demo certificate unless `ISSUER_CERT_CHAIN_PEM`): a wallet that only trusts the external issuer's certificate may show them as untrusted, and relying parties accept them in demo mode (`TRUST_ANY_ISSUER`).
* **Validity.** A credential offer of the local issuer is valid for 60 minutes (`ISSUER_OFFER_TTL_MINUTES`, 1-1440) and a presentation request (the QR code / link of a verification page) for 30 minutes (`VP_REQUEST_TTL_MINUTES`, 1-1440). The validity of an offer made by the external issuer is decided by that issuer.
* **mDL backup (local issuer) and proximity sharing.** Proximity sharing (wallet to reader over BLE/NFC, ISO 18013-5) only works with an **mdoc**: an SD-JWT cannot be shared that way. The local demo issuer therefore also issues the driving licence as an mdoc (`demo_mdl_mdoc`: IssuerSigned with the MSO, full-date elements, the holder's key as device key, ES256 COSE signature, the issuer certificate chain in x5chain; same docType and namespace `org.iso.18013.5.1` as the SIGMA licence). A proximity reader only accepts it if it trusts the issuer certificate: the self-signed demo certificate (with the mdoc document-signer EKU) is in no reader's trust list, so give the reader the certificate or set `ISSUER_CERT_CHAIN_PEM` (+ `ISSUER_SIGNING_KEY_JWK`) from a CA it trusts (e.g. the EUDI test CA). Online presentation of the mdoc to Demo Drive works (round trip covered by `tests/mdoc-issue.test.ts`).
* **mDL backup (local issuer).** While the SIGMA issuer's mDL issuance fails on a wallet, the driving licence can be issued by the local demo issuer as an **SD-JWT** (`demo_mdl`, vct `urn:eudi:demo:mdl:1`, self-signed `x5c`): on the admin form (`/demo-issuer/admin?uc=mdl`) choose *Local demo issuer* (the typed values are issued as they are, without a record check; missing licence number / dates are filled in), or press *Issue locally (backup)* on a sample record of the portal. Demo Drive asks for the mdoc licence (SIGMA) **or** the SD-JWT one (local) in the same request.

* **Registration certificate (the relying party's name in the wallet).** Wallets built on the EUDI wallet kit show the relying party's `name` and `purpose` from its *registration certificate* (a JWT of type `rc-wrp+jwt`, ETSI TS 119 475) carried in the request's `verifier_info` parameter: `[{ "format": "registration_cert", "data": "<JWT>" }]` (not in `client_metadata`). Set `VP_REGISTRATION_CERT` (all RPs) and/or `RP_<ID>_REGISTRATION_CERT` (e.g. `RP_BANK_REGISTRATION_CERT`, `RP_UNIVERSITY_REGISTRATION_CERT`, …; or `registrationCertificate` in `config/rps.json`). The certificate is issued by a registrar for **one** verifier (its LEI is the `sub`), so it cannot be generated here: obtain one per RP and paste it in. It is sent only in **signed** requests (`VP_CLIENT_ID_SCHEME=x509_hash` or `x509_san_dns` with the verifier certificate, fetched through `request_uri`); it is about 15 KB, far too large for the unsigned by-value link / QR code of the `redirect_uri` scheme, and a wallet only trusts it next to an X.509 access certificate whose `organizationIdentifier` equals the certificate's `sub`. `GET /vp/verifier` reports per RP what is sent (name, purpose, subject, expiry, `matches_access_certificate`) and why a configured certificate is *not* sent. **Default:** `config/registration-cert.jwt` ships the EUDI reference registrar's *test* certificate ("Web Verifier (PROD)", purpose "For Testing Purposes", LEI `LEIXG-529900T8BM49AURSDO55`) and is used for **all** RPs until `VP_REGISTRATION_CERT` / `RP_<ID>_REGISTRATION_CERT` override it (`VP_REGISTRATION_CERT=none` turns it off). It identifies the EUDI test verifier, not IN Groupe: replace it with a certificate issued for your own verifier. **Unsigned links:** `VP_REGISTRATION_LINKS` = `button` (default: only the *Open in wallet* button of the verification page carries it, the QR code stays small), `all` (every link, about 15 KB: no QR code) or `off`. **Only where it covers the request:** a registration certificate lists the credentials (type and claims) its holder is registered to request, and a wallet that checks a request against it refuses what lies outside. The verifier therefore attaches `verifier_info` only when the certificate covers EVERY credential and claim of that request (a certificate without a `credentials` list restricts nothing we know of). The shipped EUDI test certificate registers PID, mDL, photo ID, EHIC, PDA1 and a learning credential, so the PID requests get it and the eShop payment attestation / birth certificate requests do not; `GET /vp/verifier` shows per presentation whether it is attached and why not.
* **Issuer portal (`/demo-issuer`).** Modelled on the SIGMA issuer's own in-person portal / the WalletTester pre-authorised-code workflow, in IN Groupe branding: 1. pick a use case (only those in the issuer's live catalogue), 2. pick a sample record (table with portrait and all attributes), 3. *Create offer* → QR code, wallet button, transaction code, pre-authorised code and a copyable deeplink. The records are snapshots of the issuer portal's public data files in `config/portal/` (`user_pid_claims.json`, `birth_certificate_claims_sd_jwt.json`); a test keeps them in sync with the sample users in `config/rps.json`. *Use other identifiers* creates an offer for an identifier / credential identifier you type. The WalletTester's identity-proofing flows (Colombia, Finland, Netherlands, DTC) need an identity-verification backend and are not included.
* **PID route.** `eu.europa.ec.eudi.pid_mdoc` is issued from a stored record (pre-authorised offer + 6-digit code) and works only for an `identifier` / credential identifier pair that exists in the issuer's system of record. The working pairs are the ones the issuer's own in-person portal lists (`/in-person-portal/assets/jsons/user_pid_claims.json`): `user-pid-mdoc-001` / `credential_id_1_mdoc` and `user-pid-mdoc-002` / `credential_id_2_mdoc`. Anything else yields an empty PID or `CredentialIssuanceError` in the wallet. The eMRTD/IdP-login configuration (`pid_mdoc_emrtd`) needs a real passport and is not offered in the console.
* **The credential identifier matters.** The issuer looks the record up by `identifier` **and** `credential_identifiers`. The WalletTester sends `credential_id_1` for PID users and `birth_certificate_full_data` for birth-certificate users; **omitting it produces an empty credential** (a PID card whose fields all read "UNKNOW", plus a download error in the wallet). Delete such a credential in the wallet before re-issuing.
* **The claim values are not part of the request.** The issuer fills the credential from its own system of record for the given `identifier`; a relying party cannot supply data. Offer creation does not validate the identifier (an unknown one fails later, when the wallet fetches the credential). Which identifiers carry which data has to come from the SIGMA team.
* **Account / payment attestations** are not offered by this issuer (no credential configuration, no record), so they stay with the local demo issuer. They switch automatically once SIGMA offers a configuration with the same `vct`, **and** its system of record holds the data: the bank cannot push the customer's account data into a SIGMA credential through this API.

### Verifier certificate (wallet trust)

Wallets evaluate the certificate that signs the request object. A wallet that answers *"Trust evaluation failed: the certificate '<host>' is not trustworthy"* does not know the verifier's certificate: the **self-signed demo certificate** the app generates at startup is never trusted. `GET /vp/verifier` shows exactly what the service currently signs with (subject, issuer, validity, PEM chain, `x509_hash` / `x509_san_dns` client identifiers).

Pick one:

1. **Certificate from the wallet's trusted PKI (recommended).** `npm run gen:csr -- <your-host>` writes `verifier-cert-out/csr.pem` (subject `CN=<host>`, SAN `dNSName=<host>`) and `key-env.txt`. Have the CA that the wallet trusts (e.g. the IN Groupe / SIGMA PKI) sign the CSR, then set `VERIFIER_SIGNING_KEY_JWK` (from `key-env.txt`) and `VERIFIER_CERT_CHAIN_PEM` (returned chain, leaf first, newlines as `\n`).
2. **Your own demo CA, added to the wallet's trust anchors.** `npm run gen:verifier-cert -- <your-host>` creates a root CA and a leaf certificate for the host. Give `verifier-cert-out/ca.pem` to whoever manages the wallet's trust anchors; set `VERIFIER_SIGNING_KEY_JWK` and `VERIFIER_CERT_CHAIN_PEM` from `verifier-cert-out/env.txt`. The script also prints the `x509_hash` client id, in case the wallet pins that instead.
3. **No certificate (quick test only).** `VP_CLIENT_ID_SCHEME=redirect_uri` sends the request unsigned and by value (minimum claims, so the link fits a QR code). The verifier is then not authenticated at all, and wallets that enforce HAIP may refuse it.

`verifier-cert-out/` is git-ignored: the files contain a private key, never commit or share them. Certificates from the scripts are valid for one year.

**Benin PID rulebook.** Claim names follow the *Benin PID / Birth Certificate Rulebook v2.0* (standard EUDI element names); identifiers follow the live SIGMA issuer metadata (see *SIGMA issuer connection*): PID mdoc docType/namespace `eu.europa.ec.eudi.pid.1` (the rulebook's example SD-JWT `vct` `https://credentials.benin.example/pid` is still accepted), birth certificate `vct` `urn:eudi:birth_certificate:1`; claims `family_name`, `given_name`, `birth_date`, `birth_place`, `birth_country`, `nationality`, `resident_address`, … (see `config/rps.json`). The sensitive `personal_administrative_number` and the portrait are never requested. SD-JWT PIDs that use the older EU names (`birthdate`, `nationalities`, `address`, `place_of_birth`) are mapped to these names.

**HAIP wallets.** The defaults follow the OpenID4VC High Assurance Interoperability Profile: DCQL, signed request object with `x509_hash` client identifier, and an **encrypted** response (`direct_post.jwt`, ECDH-ES, A128GCM or A256GCM). A wallet that reports *"HAIP profile requires an encrypted response mode"* was talking to an older build with `direct_post`. The DC API (`dc_api`) transport is not implemented (redirect/QR/deeplink only). If the wallet shows *"Unknown relying party"*, the verifier certificate is not known to it: register it (see the verifier identity above) – a self-signed demo certificate is never recognised by a production wallet.

> Interoperability with real wallets could not be tested in the build environment. The protocol layers are covered by automated tests that act as a wallet over HTTP, but expect some per-wallet tuning of `VP_RESPONSE_MODE`, `VP_QUERY_LANGUAGE`, `VP_CLIENT_ID_SCHEME` and `VP_DEEPLINK_BASE`.

## Configuration

Everything is configured with environment variables (see `.env.example`); credential-related defaults live in `config/rps.json`. Secrets are only ever read from the environment.

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `3000` | injected by Render |
| `PUBLIC_BASE_URL` | `RENDER_EXTERNAL_URL`, else `http://localhost:PORT` | base for all wallet-facing URLs |
| `SESSION_SECRET` | – | required in production |
| `MOCK_MODE` | `false` | simulated wallet on/off |
| `MULTI_CREDENTIAL` | `false` | university: one combined request vs two |
| `VP_CLIENT_ID_SCHEME` | `x509_hash` | or `x509_san_dns`, `redirect_uri` (unsigned, by value) |
| `VP_RESPONSE_MODE` | `direct_post.jwt` | encrypted response (HAIP); or `direct_post` |
| `VP_QUERY_LANGUAGE` | `dcql` | or `pex` |
| `VP_DEEPLINK_BASE` | `openid4vp://authorize` | wallet invocation scheme |
| `TRUSTED_ISSUERS`, `TRUSTED_CA_PEM` | empty | who may issue credentials accepted by the verifier |
| `VERIFIER_SIGNING_KEY_JWK`, `VERIFIER_CERT_CHAIN_PEM` | generated | verifier identity (secrets) |
| `ISSUER_MODE` | `local` | `local` or `external` |
| `ISSUER_SIGNING_KEY_JWK` | ephemeral | local issuer key (secret) |
| `ISSUER_TX_CODE` | `false` | local issuer: require a 4-digit transaction code |
| `ISSUER_API_BASE_URL`, `ISSUER_EXTERNAL_*`, `ISSUER_API_TOKEN`, `ISSUER_CLIENT_ID`, `ISSUER_CLIENT_SECRET` | – | external issuer |
| `ATTESTATION_<KEY>_CONFIG_ID` / `_VCT` / `_ACCEPTED_VCT` | from `rps.json` | `KEY` = `PID`, `ACCOUNT`, `PAYMENT`, `BIRTH_CERTIFICATE` |
| `RP_<ID>_THEME_COLOR`, `BRAND_PRIMARY`, `BRAND_ACCENT` | from config | styling |

`config/rps.json` defines, per RP, which credential types and claims it requests (`presentations`) and what it can issue (`attestations`), plus the attestation catalogue (`credentialConfigurationId`, `vct`, claims).

### Local issuer (OpenID4VCI)

Issuer identifier `<PUBLIC_BASE_URL>/issuer`.

| Endpoint | |
|---|---|
| `/.well-known/openid-credential-issuer/issuer` (also `/issuer/.well-known/…`) | credential issuer metadata (display names in all 8 languages) |
| `/.well-known/oauth-authorization-server/issuer` | authorization server metadata (pre-authorised grant, anonymous) |
| `/.well-known/jwt-vc-issuer/issuer` | signing keys (JWKS) for verifiers |
| `GET /issuer/offers/:id` | credential offer (`credential_offer_uri` target) |
| `POST /issuer/token` | `urn:ietf:params:oauth:grant-type:pre-authorized_code` (+ `tx_code`) |
| `POST /issuer/nonce` | fresh `c_nonce` |
| `POST /issuer/credential` | accepts `proofs.jwt[]` (1.0) or `proof.jwt` (drafts); returns `credentials[0].credential` and `credential` |

Credential configurations: `demo_pid`, `demo_bank_account`, `demo_bank_payment`, `demo_birth_certificate`. Offers expire after 10 minutes, are single-use, and `tx_code` is limited to 5 attempts. Signing key: set `ISSUER_SIGNING_KEY_JWK`, otherwise credentials stop verifying after a restart.

### External issuer

`ISSUER_MODE=external` sends offer creation to the SIGMA issuer through **one module, `src/issuer/external.ts`** (request/response schema in the previous section; default path `/offer`, `ISSUER_EXTERNAL_OFFER_PATH`; authentication `none` by default, `bearer` / `client_credentials` supported should the API be protected later). The offer's `tx_code` is shown on the offer page. Attestations the external issuer does not offer fall back to the local demo issuer (`ISSUER_FALLBACK_LOCAL`).

### Verifier behaviour

* Request object signed with an X.509 chain (`x509_san_dns:<host>`), `request_uri` (GET and POST with `wallet_nonce`), or unsigned by value (`redirect_uri:` scheme).
* `direct_post.jwt`: a per-request ECDH-ES P-256 key is published in `client_metadata.jwks`; responses are decrypted (A128GCM). Plain responses are refused in this mode.
* Per presentation the verifier checks: issuer signature (local key, `x5c` chain to `TRUSTED_CA_PEM`, or JWKS of a `TRUSTED_ISSUERS` entry), validity window, accepted `vct`, disclosure digests (no forged, duplicate or unreferenced disclosures), mandatory key binding (`cnf.jwk`, `kb+jwt`, `aud`, `nonce`, freshness, `sd_hash`), `state`, single use. Only requested claims are kept (data minimisation).
* **PID formats:** the PID is requested as `dc+sd-jwt` **or** `mso_mdoc` (alternatives in DCQL `credential_sets`; `ATTESTATION_PID_FORMATS` to restrict). mdoc verification covers the issuer signature and `x5chain`, element digests against the MSO, validity, and the device signature over the OpenID4VP `SessionTranscript` (1.0 handover; with and without the `client_id` prefix and the encryption-key thumbprint). The request asks for the full claim set but accepts the minimum (`given_name`, `family_name`, `birthdate`) via DCQL `claim_sets`, so a PID lacking e.g. an address still matches. Accepted SD-JWT `vct` values default to `urn:eudi:pid:1` and `urn:eu.europa.ec.eudi:pid:1` (`ATTESTATION_PID_ACCEPTED_VCT`, `*` = any).
* **Trust:** `TRUST_ANY_ISSUER=true` (demo) accepts any issuer after checking the signature against the credential's own key/certificate; the dashboard shows a warning chip. For anything stricter use `TRUSTED_CA_PEM` / `TRUSTED_ISSUERS`.
* **Diagnostics:** `GET /vp/diagnostics` (on by default, `DIAGNOSTICS_ENDPOINT=false` to disable; shows no claim values or tokens) lists recent events, including what the wallet reports about itself. The server also logs what the wallet reports about itself when it fetches the request object (supported formats, response modes, client-id prefixes), and the failure page shows technical details of why a presentation was rejected. A wallet-side error such as `NoMatchingDocumentsException` means the wallet found no credential matching the query: compare its PID format / `vct` / claims with the DCQL in `GET /vp/request/:id`.
* Limits: ES256 only, no `deviceMac` (device signature only), no revocation/status-list checking, no transaction data (the eShop shows a banner that transaction-bound SCA comes later).

## Internationalisation

`src/i18n/locales/*.json` (flat keys, `{placeholders}`), English is the fallback. `npm run check:i18n` and the test suite enforce identical keys and placeholders in all locales. The translations were drafted by an AI model and **should be reviewed by native speakers** before external use (Maltese in particular). To add a language: add `xx.json`, add it to `LOCALES` in `src/i18n/index.ts`.

## Accessibility

Landmarks and skip link, one `h1` per page, visible focus ring, 44 px targets, no colour-only information, labelled form controls with an error summary, `aria-live` wallet status, QR codes with text alternative and an always-available text link, `<details>`-based language switcher (works without JavaScript), reduced-motion and forced-colours support, reflow down to 320 px. The only script (`public/js/verify-poll.js`) is progressive enhancement; a no-JS button continues the flow.

`npm run a11y` (with the app running in mock mode) walks every flow on a desktop and a phone viewport and runs **axe-core** (WCAG 2.0–2.2 A/AA rules) on each page. Automated checks find only part of the issues: do a manual pass (screen reader, keyboard-only, 200 % zoom) before claiming conformance.

## Deploy to Render

1. Push this repository to GitHub.
2. In Render: **New → Blueprint**, select the repo. Render reads `render.yaml` (one web service, Node 20, plan *starter*, EU region, health check `/healthz`, **one instance** – state is in memory).
3. Fill in the variables marked `sync: false` when prompted (all optional for a first mock-mode deploy). `SESSION_SECRET` is generated for you. Recommended for a real deployment:
   * `ISSUER_SIGNING_KEY_JWK` and `VERIFIER_SIGNING_KEY_JWK` (`npm run keygen`), `VERIFIER_CERT_CHAIN_PEM`
   * `TRUSTED_ISSUERS` (IN Groupe Issuer URL) and/or `TRUSTED_CA_PEM`
   * `PUBLIC_BASE_URL` if you use a custom domain (otherwise `RENDER_EXTERNAL_URL` is used automatically)
   * `MOCK_MODE=false` once a real wallet is connected
4. Deploy and open `https://<service>.onrender.com/`. Check `/healthz` and `/.well-known/openid-credential-issuer/issuer`.
5. **No redirect URIs have to be registered** anywhere: OpenID4VP uses `response_uri` values generated per request (`<PUBLIC_BASE_URL>/vp/response/<id>`). Instead, register the **verifier identity** with the wallet/trust list operator (certificate / `client_id` `x509_san_dns:<host>`) as your trust framework requires.

## Tests

```bash
npm test              # vitest: SD-JWT, issuer + verifier over HTTP (acting as a wallet), trust, config, i18n, adapters
npm run build         # tsc → dist/
npm run a11y          # browser walk-through + axe-core (app must be running with MOCK_MODE=true)
```

## Security notes and limitations

* State (sessions, offers, verifier transactions) is **in memory**: single instance, lost on restart, bounded (5 000 open offers/transactions).
* No rate limiting, WAF or revocation handling: put the app behind proper infrastructure for anything beyond demos.
* `TRUSTED_ISSUERS=*` is accepted outside production only.
* Helmet with a strict CSP (`script-src 'self'`, no inline styles), `Secure`/`HttpOnly`/`SameSite=Lax` session cookie in production, `trust proxy` enabled. Logs contain no tokens, credentials or personal claims (sensitive keys are also redacted in production).
* A generated verifier certificate and an ephemeral issuer key are fine for demos; supply real keys for anything else.

## Project layout

```
config/            rps.json (RPs, presentations, attestation catalogue), brand.json (placeholder IN Groupe branding)
src/sdjwt/         SD-JWT VC issue / present / verify
src/issuer/        local OpenID4VCI issuer, external adapter, provider switch, QR + deeplinks
src/verifier/      OpenID4VP verifier: identity, DCQL/PEX, trust, transactions, HTTP endpoints
src/mock/          simulated wallet + demo personas
src/rps/           bank, eshop, university, electricity, rental, jobs, health, insurance routers (+ shared verification flow)
src/i18n/          8 locales
views/ public/     EJS templates, per-site CSS skins, placeholder logo
tests/ scripts/    vitest suites; a11y walk-through, key generator, i18n check
```

**Branding.** The whole demo shares one design system modelled on the IN Groupe Person Portal (white header with logo, divider and product name; light-grey canvas; white cards with fine borders; Inter; navy actions; step indicator in the issuer portal), with each RP keeping only its own accent colour. The IN Groupe logo and colours are those of the IN Groupe Person Portal, used with the owner's permission: the logo is `public/img/in-groupe-portal-logo.png` (the portal's own `branding/logo` image), navy `#003087` (hover `#002973`), red accent `#e4002b`, text `#14263a`, canvas `#f3f6f8`, borders `#d8e1e9`, Inter. Each demo RP keeps its own accent colour (bank emerald, eShop indigo, university burgundy, energy green, rental blue). Fonts are self-hosted (SIL OFL, Latin + Latin Extended for Maltese).

## What to configure on the SIGMA / IN Groupe side

* **Verifier**: register the verifier identity (certificate chain / `client_id` `x509_san_dns:<host>`) with the wallet provider or trust list; confirm which `client_id` scheme, `response_mode` (`direct_post` vs `direct_post.jwt`), query language (DCQL vs PEX) and invocation scheme (`openid4vp://`, `haip://`, …) the SIGMA wallet supports.
* **PID trust**: issuer URL(s) (`TRUSTED_ISSUERS`) or CA roots (`TRUSTED_CA_PEM`) of the IN Groupe PID Issuer; the PID `vct` and format (`dc+sd-jwt` vs `mso_mdoc`, claim names such as `nationalities`, `place_of_birth`, `address`) – override with `ATTESTATION_PID_ACCEPTED_VCT` / `config/rps.json`.
* **External Issuer** (if used): offer-creation API (URL, auth, request and response schema → `src/issuer/external.ts`), `credential_configuration_id`s for account, payment and birth-certificate attestations (`ATTESTATION_*_CONFIG_ID`), claim names.
* **Wallet side**: the wallet must trust the local issuer's metadata (`<PUBLIC_BASE_URL>/issuer`) for demo credentials, and must be able to reach the Render service over HTTPS.

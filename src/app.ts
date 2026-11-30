import express, { type NextFunction, type Request, type Response } from 'express';
import session from 'express-session';
import helmet from 'helmet';
import MemoryStore from 'memorystore';
import fs from 'node:fs';
import path from 'node:path';
import { ROOT_DIR, type AppConfig } from './config.js';
import { i18nMiddleware } from './i18n/index.js';
import { issuerRouters } from './issuer/local/routes.js';
import { log } from './logger.js';
import { adminRouter } from './routes/admin.js';
import { extrasRouter } from './routes/extras.js';
import { labRouter } from './routes/lab.js';
import { rpRouterFor } from './rps/index.js';
import type { Services } from './services.js';
import { vpRouter } from './verifier/routes.js';
import { VpError } from './verifier/service.js';
import './session.js';

/** Build identifier for cache-busting static URLs (Render exposes the commit). */
const ASSET_VERSION = (process.env.RENDER_GIT_COMMIT ?? String(Date.now())).slice(0, 8);

export function createApp(cfg: AppConfig, svc: Services) {
  const app = express();
  const ctx = { cfg, svc };

  app.set('trust proxy', 1); // Render terminates TLS in front of the app
  app.set('view engine', 'ejs');
  app.set('views', path.join(ROOT_DIR, 'views'));
  app.disable('x-powered-by');

  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"], // only /js/verify-poll.js (progressive enhancement); no inline scripts
          styleSrc: ["'self'"], // no inline styles anywhere
          imgSrc: ["'self'", 'data:'], // data: = inline QR codes
          formAction: ["'self'"],
          frameAncestors: ["'none'"],
          objectSrc: ["'none'"],
          upgradeInsecureRequests: cfg.isProduction ? [] : null,
        },
      },
    }),
  );

  // Assets are revalidated (ETag) on every load, except fonts. URLs also carry ?v=<build> so a new deploy is never masked by a cached copy.
  app.use(express.static(path.join(ROOT_DIR, 'public'), {
    setHeaders: (res, file) => res.setHeader('Cache-Control', file.includes(`${path.sep}fonts${path.sep}`) ? 'public, max-age=604800' : 'public, max-age=0, must-revalidate'),
  }));

  // Wallet-facing protocol endpoints: no browser session, no i18n.
  app.use('/vp', vpRouter(svc.verifier, cfg.diagnostics));
  const issuer = issuerRouters(svc.local, cfg.diagnostics ? (e) => svc.verifier.record(e as { event: 'issuer_request' }) : undefined);
  app.use(issuer.wellKnown);
  app.use('/issuer', issuer.main);

  app.get('/healthz', (_req, res) => void res.status(200).json({ status: 'ok' }));

  // ---- Browser-facing app ----
  const Store = MemoryStore(session);
  app.use(express.urlencoded({ extended: false }));
  app.use(
    session({
      name: 'rp_playground_sid',
      secret: cfg.sessionSecret,
      resave: false,
      saveUninitialized: false,
      store: new Store({ checkPeriod: 15 * 60 * 1000 }),
      cookie: { httpOnly: true, sameSite: 'lax', secure: cfg.isProduction, maxAge: 60 * 60 * 1000 },
    }),
  );
  app.use(i18nMiddleware(cfg.isProduction));
  app.use((req: Request, res: Response, next: NextFunction) => {
    res.locals.v = ASSET_VERSION;
    res.locals.brand = cfg.brand;
    res.locals.mockMode = cfg.mockMode;
    res.locals.issuerMode = cfg.issuer.mode;
    res.locals.multiCredential = cfg.multiCredential;
    res.locals.trustAny = cfg.verifier.trustAnyIssuer;
    res.locals.rps = cfg.rps;
    res.locals.rp = undefined;
    res.locals.skin = 'dashboard';
    res.locals.basePath = '';
    res.locals.flash = req.session.flash;
    if (req.session.flash) delete req.session.flash;
    next();
  });

  // Proximity verifier app downloads (files live in public/downloads; absent files render as "not available yet").
  const DOWNLOADS = path.join(ROOT_DIR, 'public', 'downloads');
  const verifierFiles = [
    { id: 'android', file: 'IN-Groupe-Verifier.apk', type: 'application/vnd.android.package-archive' },
    { id: 'ios', file: 'IN-Groupe-Verifier-unsigned.ipa', type: 'application/octet-stream' },
  ];
  app.get('/downloads/:file', (req, res, next) => {
    const f = verifierFiles.find((v) => v.file === req.params.file);
    if (!f) return next();
    res.download(path.join(DOWNLOADS, f.file), f.file, (err) => { if (err && !res.headersSent) next(); });
  });
  app.get('/', (_req, res) => {
    // The iOS IPA is built and kept in public/downloads but its link is hidden from the dashboard for now.
    const verifierApps = verifierFiles.filter((v) => v.id !== 'ios').map((v) => {
      const full = path.join(DOWNLOADS, v.file);
      const ok = fs.existsSync(full);
      return { id: v.id, file: v.file, available: ok, sizeMb: ok ? Math.round(fs.statSync(full).size / 1048576) : 0 };
    });
    res.render('dashboard', { title: res.locals.t('dash.title'), verifierApps });
  });
  app.use(adminRouter(ctx));
  app.use(labRouter(ctx)); // the issuance workspace (identity → credentials → offer) takes over /demo-issuer when the issuer's data API is known
  app.use(extrasRouter(ctx));
  for (const rp of cfg.rps) app.use(`/${rp.id}`, rpRouterFor(ctx, rp));

  app.use((_req, res) => res.status(404).render('error', { title: res.locals.t('error.title'), message: res.locals.t('error.not_found'), retryHref: '/' }));

  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  app.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
    log.error('unhandled error', { path: req.path, error: err instanceof Error ? err.message : String(err) });
    if (res.headersSent) return;
    if (err instanceof VpError) {
      res.status(err.status === 503 ? 503 : 400).render('error', { title: res.locals.t('error.title'), message: res.locals.t('error.generic'), retryHref: '/' });
      return;
    }
    res.status(500).render('error', { title: res.locals.t?.('error.title') ?? 'Error', message: res.locals.t?.('error.generic') ?? 'Something went wrong.', retryHref: '/' });
  });

  return app;
}

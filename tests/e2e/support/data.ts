export const KEYS = {
  acmeAdmin: 'acme-admin-key-01',
  acmeViewer: 'acme-viewer-key-01',
  globexAdmin: 'globex-admin-key-01',
  globexViewer: 'globex-viewer-key-01',
} as const;

export const USERS = {
  bob: { email: 'bob@acme.example', password: 'AcmeViewer!2026', totpSecret: 'JBSWY3DPEHPK3PXQ' },
} as const;

export const SESSION_STORAGE_KEY = 'mini-gauntlet.session';

// Two pretend websites for the end-to-end tests: one that leaks in every way unlatched
// knows about, and one that is set up correctly. Both answer unknown paths with their
// home page and a 200 status, the way single-page apps do.

import { anonJwt, fakeFetch, fakes } from './helpers.js';

export const REF = 'abcdefghijklmnopqrst';
export const SUPABASE = `https://${REF}.supabase.co`;
export const RTDB = 'https://leaky-app-default-rtdb.firebaseio.com';

/** Values that must never show up in any report. */
export const PRIVATE_VALUES = {
  email: 'jane.doe@private.example',
  phone: '+15550100200',
  envValue: 'hunter2-super-private-value',
  rtdbValue: 'rtdb-private-value',
};

export const secrets = {
  openai: fakes['openai-key'](),
  stripe: fakes['live-secret-key'](),
  github: fakes['github-token'](),
};

const html = (body, headers = {}) => ({ status: 200, body, headers: { 'content-type': 'text/html; charset=utf-8', ...headers } });
const js = (body) => ({ status: 200, body, headers: { 'content-type': 'application/javascript' } });

export function leakySite() {
  const anon = anonJwt(REF);
  const home = `<!doctype html><html><head>
    <link rel="modulepreload" href="/assets/vendor-111.js">
    <script type="module" src="/assets/index-abc.js"></script>
    <script src="https://www.googletagmanager.com/gtag/js?id=G-TEST"></script>
    </head><body><div id="root"></div>
    <a href="/login">Log in</a> <a href="/logo.png">Logo</a> <a href="https://other.example/x">Elsewhere</a>
    </body></html>`;
  const bundle = `const sb=createClient("${SUPABASE}","${anon}");
    sb.from("profiles").select("*");sb.from('posts').select();sb.from("secret_notes").select();
    sb.storage.from("avatars").upload(f);Array.from("abc");
    const ai=new OpenAI({apiKey:"${secrets.openai}",dangerouslyAllowBrowser:true});
    const fb={apiKey:"${fakes['google-api-key']()}",authDomain:"leaky-app.firebaseapp.com",databaseURL:"${RTDB}",projectId:"leaky-app"};
    const lazy=()=>import("./chunk-lazy.js");
    //# sourceMappingURL=index-abc.js.map`;
  const map = JSON.stringify({
    version: 3,
    sources: ['../../src/lib/supabase.ts', '../../src/App.tsx', '../../node_modules/react/index.js'],
    sourcesContent: [`// TODO remove before launch\nconst GITHUB_TOKEN = "${secrets.github}";`],
    mappings: 'AAAA',
  });

  return fakeFetch((url) => {
    if (url.hostname === 'leaky.test') {
      switch (url.pathname) {
        case '/assets/index-abc.js': return js(bundle);
        case '/assets/vendor-111.js': return js('export const react="react";');
        case '/assets/chunk-lazy.js': return js(`export const pay=new Stripe("${secrets.stripe}");`);
        case '/assets/login.js': return js('console.log("login")');
        case '/assets/index-abc.js.map': return { status: 200, body: map, headers: { 'content-type': 'application/json' } };
        case '/login': return html('<html><body><script src="/assets/login.js"></script></body></html>');
        case '/.env': return { status: 200, body: `# local settings\nDATABASE_URL=${PRIVATE_VALUES.envValue}\nOPENAI_API_KEY=${PRIVATE_VALUES.envValue}\n` };
        case '/.git/HEAD': return { status: 200, body: 'ref: refs/heads/main\n' };
        case '/.git/config': return { status: 200, body: '[core]\n\trepositoryformatversion = 0\n' };
        default: return html(home, { 'set-cookie': 'session_id=abc123; Path=/' });
      }
    }
    if (url.href.startsWith(SUPABASE)) {
      switch (url.pathname) {
        case '/rest/v1/':
          return {
            body: {
              definitions: {
                profiles: { properties: { id: {}, email: {}, phone: {}, plan: {} } },
                posts: { properties: { id: {}, title: {}, body: {} } },
                secret_notes: { properties: { id: {}, note: {} } },
              },
            },
          };
        case '/rest/v1/profiles':
          return { body: [{ id: 1, email: PRIVATE_VALUES.email, phone: PRIVATE_VALUES.phone, plan: 'pro' }], headers: { 'content-range': '0-0/1204' } };
        case '/rest/v1/posts':
          return { body: [{ id: 1, title: 'Hello', body: 'World' }], headers: { 'content-range': '0-0/12' } };
        case '/rest/v1/secret_notes':
          return { body: [], headers: { 'content-range': '*/0' } };
        case '/storage/v1/bucket': return { body: [] };
        case '/auth/v1/settings': return { body: { mailer_autoconfirm: true, disable_signup: false } };
        default: return { status: 404, body: { code: 'PGRST205' } };
      }
    }
    if (url.href.startsWith(RTDB) && url.pathname === '/.json') {
      return { body: { users: PRIVATE_VALUES.rtdbValue, orders: true } };
    }
    return undefined;
  });
}

const SAFE_HEADERS = {
  'strict-transport-security': 'max-age=63072000',
  'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'set-cookie': 'session_id=abc123; Path=/; HttpOnly; Secure; SameSite=Lax',
};

export function cleanSite() {
  const home = '<!doctype html><html><head><script type="module" src="/assets/app.js"></script></head><body></body></html>';
  const bundle = `const sb=createClient("${SUPABASE}","${anonJwt(REF)}");sb.from("profiles").select();
    const stripe=Stripe("pk_${'live'}_51abcdefghijklmnopqrstuvwxyz");const hint={password:"Enter your password"};`;

  return fakeFetch((url) => {
    if (url.hostname === 'clean.test') {
      if (url.pathname === '/assets/app.js') return js(bundle);
      return html(home, SAFE_HEADERS); // every unknown path, /.env included, is the home page
    }
    if (url.href.startsWith(SUPABASE)) {
      if (url.pathname === '/rest/v1/') return { status: 404, body: {} };
      if (url.pathname === '/rest/v1/profiles') return { body: [], headers: { 'content-range': '*/0' } };
      if (url.pathname === '/auth/v1/settings') return { body: { mailer_autoconfirm: false } };
      return { status: 403, body: { message: 'forbidden' } };
    }
    return undefined;
  });
}

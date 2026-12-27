// A deliberately broken little site to try unlatched on.
//
//   node examples/leaky-app/server.js
//   npx github:rohnringo3-tech/unlatched localhost:4173
//
// Every "secret" is random and made up when the server starts. Nothing here is a real key.

import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';

const PORT = Number(process.env.PORT ?? 4173);
const random = (length) => randomBytes(length).toString('base64url').replace(/[-_]/g, 'x').slice(0, length);

const fakeOpenAiKey = ['sk', 'proj', random(48)].join('-');
const fakeStripeKey = ['sk', 'live', random(32)].join('_');
const fakeGithubToken = ['ghp', random(36)].join('_');

const pages = {
  '/': [
    'text/html',
    `<!doctype html><html><head><title>Leaky App</title><script type="module" src="/assets/app.js"></script></head>
<body><h1>Leaky App</h1><p>Built in one evening. Shipped without a second look.</p><a href="/login">Log in</a></body></html>`,
  ],
  '/login': ['text/html', '<!doctype html><html><body><h1>Log in</h1><script type="module" src="/assets/app.js"></script></body></html>'],
  '/assets/app.js': [
    'application/javascript',
    `const ai = new OpenAI({ apiKey: "${fakeOpenAiKey}", dangerouslyAllowBrowser: true });
const loadCheckout = () => import("./checkout.js");
//# sourceMappingURL=app.js.map`,
  ],
  '/assets/checkout.js': ['application/javascript', `export const stripe = new Stripe("${fakeStripeKey}");`],
  '/assets/app.js.map': [
    'application/json',
    JSON.stringify({
      version: 3,
      sources: ['../src/main.ts', '../src/lib/deploy.ts'],
      sourcesContent: ['', `// TODO: move this before launch\nconst token = "${fakeGithubToken}";`],
      mappings: '',
    }),
  ],
  '/.env': ['text/plain', `DATABASE_URL=not-a-real-value\nOPENAI_API_KEY=${fakeOpenAiKey}\nSESSION_SECRET=${random(24)}\n`],
  '/.git/HEAD': ['text/plain', 'ref: refs/heads/main\n'],
};

createServer((request, response) => {
  const { pathname } = new URL(request.url, `http://localhost:${PORT}`);
  const page = pages[pathname];
  if (!page) {
    response.writeHead(404, { 'content-type': 'text/plain' }).end('Not found');
    return;
  }
  const headers = { 'content-type': page[0] };
  if (pathname === '/') headers['set-cookie'] = 'session_id=demo; Path=/';
  response.writeHead(200, headers).end(page[1]);
}).listen(PORT, () => {
  console.log(`Leaky App is running at http://localhost:${PORT}`);
  console.log(`Scan it from another terminal:  npx github:rohnringo3-tech/unlatched localhost:${PORT}`);
});

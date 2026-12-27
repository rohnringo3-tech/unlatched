// Makes a small build folder with a made-up key in it, for trying the scanner or the GitHub Action.
//
//   node scripts/make-leaky-folder.js ./leaky-build
//
// The key is generated here, at run time. It was never real.

import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { fakes } from '../test/helpers.js';

const folder = process.argv[2];
if (!folder) {
  console.error('Usage: node scripts/make-leaky-folder.js <folder>');
  process.exit(2);
}
mkdirSync(join(folder, 'assets'), { recursive: true });
writeFileSync(join(folder, 'index.html'), '<!doctype html><html><head><script type="module" src="/assets/app.js"></script></head><body></body></html>\n');
writeFileSync(join(folder, 'assets', 'app.js'), `export const ai = new OpenAI({ apiKey: "${fakes['openai-key']()}" });\n`);
console.log(`Wrote ${folder} with one made-up key in assets/app.js`);

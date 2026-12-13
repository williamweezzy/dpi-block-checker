import { mkdir, readFile, writeFile, copyFile, rm } from 'node:fs/promises';

const types = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/app.js': ['app.js', 'text/javascript; charset=utf-8'],
  '/nodes.js': ['nodes.js', 'text/javascript; charset=utf-8'],
  '/ip.js': ['ip.js', 'text/javascript; charset=utf-8'],
  '/style.css': ['style.css', 'text/css; charset=utf-8'],
  '/probe.py': ['probe.py', 'text/plain; charset=utf-8'],
};
const entries = await Promise.all(Object.entries(types).map(async ([route,[file,type]]) =>
  [route, {type, body: await readFile(new URL('../web/' + file, import.meta.url), 'utf8')}]));
const worker = await readFile(new URL('../worker/index.js', import.meta.url), 'utf8');
await mkdir('dist/server',{recursive:true});
await writeFile('dist/server/index.js', 'const assets = ' + JSON.stringify(Object.fromEntries(entries)) + ';\n' + worker);
// Optional settings for an existing hosted installation.
const hosting = 'dist/.openai/hosting.json';
try {
  await mkdir('dist/.openai', {recursive:true});
  await copyFile('.openai/hosting.json', hosting);
} catch (error) {
  if (error.code !== 'ENOENT') throw error;
  await rm(hosting, {force:true});
}

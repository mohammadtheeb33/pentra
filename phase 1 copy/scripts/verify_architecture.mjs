// Validate actual Mermaid syntax, OMM conventions, source coverage, and node drill-down.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const local = (...parts) => path.join(root, ...parts);
const { JSDOM } = await import(pathToFileURL(local('.tools/diagram-validation/node_modules/jsdom/lib/api.js')));
const dom = new JSDOM('<!doctype html><html><body></body></html>');
globalThis.window = dom.window;
globalThis.document = dom.window.document;
globalThis.DOMParser = dom.window.DOMParser;
const { default: mermaid } = await import(pathToFileURL(local('.tools/diagram-validation/node_modules/mermaid/dist/mermaid.esm.mjs')));
const { validateDiagram } = await import(pathToFileURL(local('.tools/omm/node_modules/oh-my-mermaid/dist/index.js')));
mermaid.initialize({ startOnLoad: false, securityLevel: 'strict' });

function walk(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
    if (entry.name === '__pycache__') return [];
    const full = path.join(dir, entry.name);
    return entry.isDirectory() ? walk(full) : [full];
  });
}
const errors = [], warnings = [];
const diagrams = walk(local('.omm')).filter(file => file.endsWith('diagram.mmd'));
let nodes = 0;
const ids = new Set();
for (const file of diagrams) {
  const relative = path.relative(root, file).replaceAll('\\', '/');
  const text = fs.readFileSync(file, 'utf8');
  const validation = validateDiagram(text);
  for (const issue of validation.issues) {
    (issue.level === 'error' ? errors : warnings).push({ file: relative, ...issue });
  }
  try { await mermaid.parse(text); }
  catch (error) { errors.push({ file: relative, rule: 'mermaid-parser', message: error.message }); }
  const declared = new Set([...text.matchAll(/^    ([a-z0-9-]+)\["/gm)].map(match => match[1]));
  for (const id of declared) {
    nodes++;
    if (ids.has(id)) errors.push({ file: relative, rule: 'global-id-collision', id });
    ids.add(id);
    if (!fs.existsSync(path.join(path.dirname(file), id, 'description.md'))) {
      errors.push({ file: relative, rule: 'missing-node-description', id });
    }
  }
  for (const edge of text.matchAll(/^    ([a-z0-9-]+) -->\|".*"\| ([a-z0-9-]+)$/gm)) {
    if (!declared.has(edge[1]) || !declared.has(edge[2])) errors.push({ file: relative, rule: 'undeclared-endpoint', edge: edge[0] });
  }
}
const inventory = JSON.parse(fs.readFileSync(local('docs/code-map/source-inventory.json'), 'utf8'));
const expected = new Set(inventory.files.map(file => file.path));
const actual = ['apps', 'packages', 'scripts', 'tests'].flatMap(base => walk(local(base)))
  .filter(file => file.endsWith('.py')).map(file => path.relative(root, file).replaceAll('\\', '/'));
for (const file of actual) if (!expected.has(file)) errors.push({ file, rule: 'unindexed-python-file' });
for (const file of [...inventory.files, ...inventory.resources]) {
  const digest = crypto.createHash('sha256').update(fs.readFileSync(local(file.path))).digest('hex');
  if (digest !== file.sha256) errors.push({ file: file.path, rule: 'stale-source-hash' });
  if (file.omm_path && !fs.existsSync(local('.omm', file.omm_path, 'description.md'))) errors.push({ file: file.path, rule: 'missing-source-description' });
}
const report = { checked_at: new Date().toISOString(), diagrams: diagrams.length, nodes,
  python_files: actual.length, resource_files: inventory.resources.length,
  errors, warnings, passed: errors.length === 0 };
fs.writeFileSync(local('docs/code-map/validation-report.json'), JSON.stringify(report, null, 2) + '\n');
console.log(JSON.stringify({ ...report, warnings: warnings.length }, null, 2));
if (errors.length) process.exitCode = 1;

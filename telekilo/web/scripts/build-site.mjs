import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const site = new URL('../dist/', import.meta.url).pathname.replace(/\/$/, '');
const root = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');

rmSync(site, { recursive: true, force: true });
mkdirSync(site, { recursive: true });

for (const entry of ['index.html', 'app', 'css', 'vendor']) {
  cpSync(join(root, 'web', entry), join(site, entry), { recursive: true });
}
cpSync(join(root, 'stickers', 'packs'), join(site, 'stickers', 'packs'), { recursive: true });
cpSync(join(root, 'stickers', 'catalog.json'), join(site, 'stickers', 'catalog.json'));

const versions = {
  noble: JSON.parse(readFileSync(join(root, 'web', 'node_modules', '@noble', 'ciphers', 'package.json'), 'utf8')).version,
  curve: JSON.parse(readFileSync(join(root, 'web', 'node_modules', '@noble', 'curves', 'package.json'), 'utf8')).version,
  hashes: JSON.parse(readFileSync(join(root, 'web', 'node_modules', '@noble', 'hashes', 'package.json'), 'utf8')).version,
};
writeFileSync(
  join(site, 'build-info.json'),
  `${JSON.stringify({ site: 'telekilo', protocol: 'telekilo/1', noble: versions, built: new Date().toISOString() }, null, 2)}\n`,
);
const checksum = readFileSync(join(root, 'web', 'vendor', 'noble.sha256'), 'utf8').trim();
console.log(`web/dist assembled (${checksum})`);

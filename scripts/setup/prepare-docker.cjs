const { randomBytes } = require('node:crypto');
const { mkdirSync, statSync, writeFileSync } = require('node:fs');
const { join } = require('node:path');

const directory = join(__dirname, '../../config/secrets');
mkdirSync(directory, { recursive: true, mode: 0o700 });
const secrets = ['database_password', 'database_app_password', 'gateway_shared_secret', 'agent_vault_secret'];
if (process.argv.includes('--nopcommerce')) secrets.push('nopcommerce_database_password');
for (const name of secrets) {
  const file = join(directory, name);
  try {
    writeFileSync(file, randomBytes(32).toString('hex') + '\n', { flag: 'wx', mode: 0o644 });
    console.log(`Created config/secrets/${name}`);
  } catch (error) {
    if (error.code !== 'EEXIST' || !statSync(file).isFile() || statSync(file).size === 0) throw error;
    console.log(`Kept config/secrets/${name}`);
  }
}

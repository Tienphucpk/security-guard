const { readFileSync } = require('node:fs');

function readSecret(name) {
  const file = process.env[`${name}_FILE`];
  const value = (file ? readFileSync(file, 'utf8') : process.env[name])?.trim();
  if (file && !value) throw new Error(`${name} file is empty`);
  return value || undefined;
}

module.exports = { readSecret };

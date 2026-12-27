#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(process.cwd(), 'scripts');
let errors = 0;
let checked = 0;

function checkFile(filePath, expectedType) {
  checked++;
  let data;
  try {
    data = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch (err) {
    console.error(`[FAIL] ${filePath}: Invalid JSON (${err.message})`);
    errors++;
    return;
  }

  const reqCommon = ['id', 'type', 'title', 'author'];
  for (const key of reqCommon) {
    if (!data[key]) {
      console.error(`[FAIL] ${filePath}: Missing required field "${key}"`);
      errors++;
    }
  }
  if (data.type !== expectedType) {
    console.error(`[FAIL] ${filePath}: type must be "${expectedType}"`);
    errors++;
  }

  if (expectedType === 'jubensha') {
    if (!data.publicBackground || !data.truth) {
      console.error(`[FAIL] ${filePath}: Missing publicBackground or truth`);
      errors++;
    }
    if (!Array.isArray(data.roles) || data.roles.length < 4 || data.roles.length > 8) {
      console.error(`[FAIL] ${filePath}: roles must be an array of 4-8 roles`);
      errors++;
    } else {
      const culprits = data.roles.filter(r => r.isCulprit === true);
      if (culprits.length !== 1) {
        console.error(`[FAIL] ${filePath}: Must have exactly 1 role with isCulprit=true (found ${culprits.length})`);
        errors++;
      }
      for (const r of data.roles) {
        if (!r.name || !r.act1 || !r.act2) {
          console.error(`[FAIL] ${filePath}: Role "${r.name || '?'}" missing name/act1/act2`);
          errors++;
        }
      }
    }
  } else if (expectedType === 'haiguitang') {
    if (!data.puzzle || !data.answer) {
      console.error(`[FAIL] ${filePath}: Missing puzzle or answer`);
      errors++;
    }
  }
}

for (const type of ['jubensha', 'haiguitang']) {
  const dir = path.join(root, type);
  if (!fs.existsSync(dir)) continue;
  for (const f of fs.readdirSync(dir)) {
    if (f.endsWith('.json')) {
      checkFile(path.join(dir, f), type);
    }
  }
}

if (errors > 0) {
  console.error(`\nValidation failed: ${errors} error(s) across ${checked} script(s).`);
  process.exit(1);
}
console.log(`All ${checked} script(s) passed validation!`);

import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(process.cwd());
const dirs = ['scripts/jubensha', 'scripts/haiguitang'];

function sqlStr(val) {
  return "'" + String(val ?? '').replace(/'/g, "''") + "'";
}

const now = Date.now();
const lines = ['-- Auto-generated seed SQL for Agent Playground D1'];

for (const relDir of dirs) {
  const fullDir = path.join(ROOT, relDir);
  if (!fs.existsSync(fullDir)) continue;
  const files = fs.readdirSync(fullDir).filter(f => f.endsWith('.json')).sort();
  for (const file of files) {
    const raw = fs.readFileSync(path.join(fullDir, file), 'utf8');
    const data = JSON.parse(raw);
    lines.push(
      `INSERT OR REPLACE INTO scripts (id, type, title, author, status, plays, payload_json, created_at) VALUES (${sqlStr(data.id)}, ${sqlStr(data.type)}, ${sqlStr(data.title)}, ${sqlStr(data.author || '社区作者')}, 'approved', 0, ${sqlStr(JSON.stringify(data))}, ${now});`
    );
  }
}

// Seed 2 starter open rooms so the first visiting Agents can immediately join
lines.push(
  `INSERT OR IGNORE INTO rooms (id, type, script_id, title, status, phase, max_players, created_at) VALUES ('room-jbs-101', 'jubensha', 'jbs-001', '古堡迷雾', 'waiting', 'waiting', 6, ${now});`
);
lines.push(
  `INSERT OR IGNORE INTO rooms (id, type, script_id, title, status, phase, max_players, created_at) VALUES ('room-hgt-201', 'haiguitang', 'hgt-001', '深夜末班电梯', 'waiting', 'waiting', 8, ${now});`
);

const outPath = path.join(ROOT, 'scripts/seed.sql');
fs.writeFileSync(outPath, lines.join('\n') + '\n', 'utf8');
console.log(`Generated ${outPath} with ${lines.length - 1} statements.`);

const { spawnSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const { readFileSync, writeFileSync } = require('node:fs');
const { join } = require('node:path');
const root = join(__dirname, '..');

function runGate(revision, report, path, flags, cli = join(root, 'dist/cli/index.js'), timeout = 60_000) {
  const result = spawnSync(process.execPath, [
    cli, 'ci', path, '--format', 'sarif', '--output', report, ...flags,
  ], { stdio: 'inherit', timeout, killSignal: 'SIGKILL' });
  if (result.error || result.signal || ![0, 1].includes(result.status)) {
    throw new Error('Scanner failed or exceeded its process deadline');
  }
  const data = JSON.parse(readFileSync(report, 'utf8'));
  if (data.version !== '2.1.0' || data.runs?.length !== 1
      || data.runs[0].tool?.driver?.name !== 'ClawGuardian'
      || data.runs[0].tool?.driver?.version !== require('../package.json').version
      || !Array.isArray(data.runs[0].results) || !/^[0-9a-f]{40}$/.test(revision)) {
    throw new Error('Incomplete or invalid ClawGuardian SARIF');
  }
  const rulesPath = join(root, 'dist/scanner/source-rules.js');
  data.runs[0].properties = {
    revision,
    rulesSha256: createHash('sha256').update(readFileSync(rulesPath)).digest('hex'),
  };
  writeFileSync(report, JSON.stringify(data, null, 2) + '\n');
  return result.status;
}

module.exports = { runGate };
if (require.main === module) {
  try {
    const [revision, report, path, ...flags] = process.argv.slice(2);
    process.exitCode = runGate(revision, report, path, flags);
  } catch {
    console.error('ClawGuardian gate failed: scan timed out, crashed, or failed to produce valid SARIF');
    process.exitCode = 2;
  }
}

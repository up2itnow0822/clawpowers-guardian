#!/usr/bin/env node
/**
 * ClawGuardian CLI - Scan skills and audit registries from the command line
 */

import { ClawGuardian } from '../scanner/guardian';
import { SarifReporter } from '../reporting/sarif';
import { writeFileSync } from 'fs';

const RESET = '\x1b[0m';
const RED = '\x1b[31m';
const GREEN = '\x1b[32m';
const YELLOW = '\x1b[33m';
const CYAN = '\x1b[36m';
const BOLD = '\x1b[1m';

function printBanner() {
  console.log(`
${CYAN}╔══════════════════════════════════════════════════╗
║          ClawGuardian v0.1.0                     ║
║          AI Agent Skill Security Scanner         ║
╚══════════════════════════════════════════════════╝${RESET}
`);
}

function printResult(result: Awaited<ReturnType<ClawGuardian['scan']>>) {
  const color = result.recommendation === 'safe' ? GREEN
    : result.recommendation === 'review' ? YELLOW
    : RED;

  console.log(`${BOLD}Skill:${RESET}          ${result.skillName} v${result.version}`);
  console.log(`${BOLD}Trust Score:${RESET}    ${color}${(result.trustScore.overall * 100).toFixed(1)}%${RESET}`);
  console.log(`${BOLD}Recommendation:${RESET} ${color}${result.recommendation === 'safe' ? 'Passed Static Scan' : result.recommendation.toUpperCase()}${RESET}`);
  console.log(`${BOLD}Threats:${RESET}        ${result.threats.length} found`);
  console.log(`${BOLD}Duration:${RESET}       ${result.duration}ms`);
  console.log();

  if (result.threats.length > 0) {
    console.log(`${BOLD}Threats:${RESET}`);
    for (const threat of result.threats) {
      const sev = threat.severity === 'critical' ? RED
        : threat.severity === 'high' ? RED
        : threat.severity === 'medium' ? YELLOW
        : GREEN;
      const loc = threat.file ? ` (${threat.file}${threat.line ? `:${threat.line}` : ''})` : '';
      console.log(`  ${sev}[${threat.severity.toUpperCase()}]${RESET} ${threat.description}${loc}`);
    }
    console.log();
  }
}

async function main() {
  const args = process.argv.slice(2);
  const command = args[0];

  if (!command || command === '--help' || command === '-h') {
    printBanner();
    console.log(`Usage:
  clawguardian scan <path>              Scan a skill directory
  clawguardian ci <path>                Scan and fail on blocked findings

Options:
  --config <path>    Policy config file (clawguardian.config.yaml)
  --format <format>  Output format: json, sarif, text (default: text)
  --output <path>    Write report to file
  --fail-on-review   In CI mode, fail on review (not just block)
  --help             Show this help
`);
    process.exit(0);
  }

  const configIdx = args.indexOf('--config');
  const configPath = configIdx >= 0 ? args[configIdx + 1] : undefined;
  const formatIdx = args.indexOf('--format');
  const format = formatIdx >= 0 ? args[formatIdx + 1] : 'text';
  const outputIdx = args.indexOf('--output');
  const outputPath = outputIdx >= 0 ? args[outputIdx + 1] : undefined;
  const failOnReview = args.includes('--fail-on-review');

  const guardian = new ClawGuardian({
    stages: ['static'],
    policy: configPath,
    outputFormat: format as 'json' | 'sarif' | 'text',
  });

  if (command === 'scan' || command === 'ci') {
    const skillPath = args[1] && !args[1].startsWith('--') ? args[1] : command === 'ci' ? '.' : '';
    if (!skillPath) throw new Error('Skill path required');
    const result = await guardian.scan(skillPath);
    const sarif = format === 'sarif' || outputPath?.endsWith('.sarif');
    if (sarif || format === 'json') {
      const report = sarif ? SarifReporter.generate(result, process.cwd()) : result;
      const json = JSON.stringify(report, null, 2);
      if (outputPath) writeFileSync(outputPath, json + '\n');
      else console.log(json);
    }
    if ((!sarif && format === 'text') || outputPath) {
      printBanner();
      console.log(`Scanning: ${skillPath}\n`);
      printResult(result);
    }
    if (command === 'ci' && (result.recommendation === 'block' ||
        (failOnReview && result.recommendation === 'review'))) {
      console.error('CI FAILED: Static scan findings require attention');
      process.exitCode = 1;
    }
  } else {
    console.error(`Unknown command: ${command}. Use --help for usage.`);
    process.exit(1);
  }
}

main().catch((err) => {
  console.error('Fatal:', err.message || err);
  process.exit(1);
});

/**
 * Static Analysis - Stage 1
 *
 * AST-based code analysis, dependency audit, permission scope,
 * and known malware signature detection.
 */

import { readFileSync } from 'fs';
import { basename, relative } from 'path';
import { instructionFindings, mcpFindings, sourceFindings, type Finding } from './source-rules';
import type { Threat, SkillMetadata, ThreatSeverity } from '../types';

const DEDUCTIONS: Record<ThreatSeverity, number> = {
  critical: 0.25, high: 0.15, medium: 0.08, low: 0.03, info: 0,
};

// Known vulnerable or malicious npm packages
const BLOCKLISTED_DEPS = new Set([
  'event-stream',           // Compromised in 2018
  'flatmap-stream',         // Malicious dependency
  'ua-parser-js',           // Compromised versions
  'coa',                    // Compromised
  'rc',                     // Compromised versions
  'colors',                 // Sabotaged by maintainer
  'faker',                  // Sabotaged by maintainer
  'node-ipc',              // Protestware
]);

export class StaticAnalyzer {
  /**
   * Run static analysis on a skill directory.
   */
  async analyze(skillPath: string, metadata: SkillMetadata): Promise<{ threats: Threat[]; score: number }> {
    const threats: Threat[] = [];
    let deductions = 0;

    // 1. Check for blocklisted dependencies
    for (const dep of Object.keys(metadata.dependencies)) {
      if (BLOCKLISTED_DEPS.has(dep)) {
        threats.push({
          id: `dep-blocklist-${dep}`,
          stage: 'static',
          severity: 'critical',
          category: 'supply-chain',
          description: `Blocklisted dependency detected: ${dep} (known compromised/malicious package)`,
          owaspMapping: 'LLM05 - Supply Chain Vulnerabilities',
          remediation: `Remove ${dep} and find a secure alternative`,
        });
        deductions += 0.3;
      }
    }

    // 2. Check for missing security indicators
    if (Object.keys(metadata.dependencies).length && !metadata.hasLockfile) {
      threats.push({
        id: 'no-lockfile',
        stage: 'static',
        severity: 'medium',
        category: 'supply-chain',
        description: 'No lockfile found (package-lock.json, yarn.lock, or pnpm-lock.yaml). Dependencies are not pinned.',
        owaspMapping: 'LLM05 - Supply Chain Vulnerabilities',
        remediation: 'Run npm install to generate a lockfile and commit it',
      });
      deductions += 0.1;
    }

    if (!metadata.hasTests) {
      threats.push({
        id: 'no-tests',
        stage: 'static',
        severity: 'low',
        category: 'quality',
        description: 'No test files detected. Skills without tests are harder to verify for correctness.',
        remediation: 'Add test files to validate skill behavior',
      });
      deductions += 0.05;
    }

    if (!metadata.hasManifest) {
      threats.push({
        id: 'no-manifest',
        stage: 'static',
        severity: 'medium',
        category: 'policy',
        description: 'No capability manifest (skill-manifest.yaml) found. Cannot enforce permission boundaries.',
        owaspMapping: 'LLM08 - Excessive Agency',
        remediation: 'Add a skill-manifest.yaml declaring required capabilities',
      });
      deductions += 0.15;
    }

    for (const file of metadata.files) {
      const name = basename(file).toLowerCase();
      const source = /\.(?:[cm]?[jt]s|[jt]sx)$/.test(name);
      const mcp = name === 'mcp.json' || name === '.mcp.json';
      const instructions = name === 'skill.md' || /\.(?:sh|bash|zsh|fish|py|ya?ml)$/.test(name)
        || /(?:^|[/\\])hooks?(?:[/\\]|\.json$)/i.test(file);
      if (!source && !mcp && !instructions) continue;

      let findings: Finding[];
      try {
        const content = readFileSync(file, 'utf-8');
        findings = source ? sourceFindings(file, content)
          : mcp ? mcpFindings(content) : instructionFindings(content);
      } catch {
        findings = [{ category: 'scan-error', severity: 'high', description: 'Could not read or analyze file', line: 1 }];
      }
      const path = relative(skillPath, file);
      const seen = new Set<string>();
      for (const finding of findings) {
        const id = `${finding.category}-${path}-${finding.line}`;
        if (seen.has(id)) continue;
        seen.add(id);
        threats.push({ id, stage: 'static', file: path, ...finding });
        deductions += DEDUCTIONS[finding.severity];
      }
    }

    const score = Math.max(0, Math.min(1, 1.0 - deductions));
    return { threats, score };
  }
}

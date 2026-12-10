/**
 * ClawGuardian - Main scanner orchestrator
 *
 * Runs static analysis and produces
 * unified trust scores and recommendations.
 */

import { readFileSync, existsSync, readdirSync, statSync, lstatSync } from 'fs';
import { join, basename } from 'path';
import { parse as parseYaml } from 'yaml';
import { StaticAnalyzer } from './static';
import { PolicyEngine } from '../policy/engine';
import { TrustScorer } from '../policy/scoring';
import { ManifestParser } from '../policy/manifest';
import type {
  ScanConfig,
  ScanResult,
  PolicyConfig,
  StageResult,
  Threat,
  SkillMetadata,
  ScanStage,
} from '../types';

const DEFAULT_STAGES: ScanStage[] = ['static'];

export class ClawGuardian {
  private config: ScanConfig;
  private policy: PolicyEngine;
  private scorer: TrustScorer;
  private staticAnalyzer: StaticAnalyzer;

  constructor(config: Partial<ScanConfig> = {}) {
    this.config = {
      stages: config.stages || DEFAULT_STAGES,
      timeout: config.timeout || 30000,
      concurrency: config.concurrency || 5,
      outputFormat: config.outputFormat || 'json',
      ...config,
    };

    let policyConfig: PolicyConfig | undefined;
    if (config.policy && existsSync(config.policy)) {
      const raw = readFileSync(config.policy, 'utf-8');
      policyConfig = parseYaml(raw) as PolicyConfig;
    }

    this.policy = new PolicyEngine(policyConfig);
    this.scorer = new TrustScorer();
    this.staticAnalyzer = new StaticAnalyzer();
  }

  /**
   * Scan a skill directory and return a full security assessment.
   */
  async scan(skillPath: string): Promise<ScanResult> {
    if (!this.config.stages.length || this.config.stages.some(stage => stage !== 'static')) {
      throw new Error('Only the static scan stage is supported');
    }
    if (!statSync(skillPath).isDirectory()) throw new Error('Scan path must be a directory');
    const startTime = Date.now();
    const metadata = this.extractMetadata(skillPath);
    const manifest = ManifestParser.parse(skillPath);
    const stages: StageResult[] = [];
    const allThreats: Threat[] = [];

    const staticResult = await this.runStage('static', () => this.staticAnalyzer.analyze(skillPath, metadata));
    stages.push(staticResult);
    allThreats.push(...staticResult.threats);

    // Compute trust score across all stages
    const trustScore = this.scorer.compute(stages, metadata);

    // Determine recommendation based on policy
    const recommendation = this.policy.recommend(trustScore, allThreats);

    return {
      skillPath,
      skillName: metadata.name,
      version: metadata.version,
      timestamp: new Date().toISOString(),
      duration: Date.now() - startTime,
      trustScore,
      threats: allThreats,
      recommendation,
      manifest: manifest || undefined,
      metadata,
      stages,
    };
  }

  private async runStage(
    stage: ScanStage,
    fn: () => Promise<{ threats: Threat[]; score: number }>
  ): Promise<StageResult> {
    const start = Date.now();
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const result = await Promise.race([
        fn(),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new Error(`Stage ${stage} timed out`)), this.config.timeout);
        }),
      ]);
      return {
        stage,
        passed: result.score >= (this.policy.getThreshold('review') || 0.7),
        duration: Date.now() - start,
        threats: result.threats,
        score: result.score,
      };
    } catch (error) {
      return {
        stage,
        passed: false,
        duration: Date.now() - start,
        threats: [{
          id: `${stage}-error`,
          stage,
          severity: 'high',
          category: 'scan-error',
          description: `Stage ${stage} failed: ${(error as Error).message}`,
        }],
        score: 0,
      };
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  private extractMetadata(skillPath: string): SkillMetadata {
    const pkgPath = join(skillPath, 'package.json');
    const skillMdPath = join(skillPath, 'SKILL.md');
    let name = basename(skillPath);
    let version = '0.0.0';
    let author: string | undefined;
    let description: string | undefined;
    let dependencies: Record<string, string> = {};

    if (existsSync(pkgPath) && lstatSync(pkgPath).isFile()) {
      try {
        const pkg = JSON.parse(readFileSync(pkgPath, 'utf-8'));
        name = pkg.name || name;
        version = pkg.version || version;
        author = pkg.author;
        description = pkg.description;
        dependencies = pkg.dependencies || {};
      } catch {
        // Invalid package.json -- will be flagged by static analysis
      }
    }

    const files = this.listFiles(skillPath);
    const totalLines = files.filter(f => /\.(?:[cm]?[jt]sx?|md|sh|py|json|ya?ml)$/i.test(f)).reduce((sum, f) => {
      try {
        return sum + readFileSync(f, 'utf-8').split('\n').length;
      } catch {
        return sum;
      }
    }, 0);

    return {
      name,
      version,
      author,
      description,
      dependencies,
      files,
      totalLines,
      hasTests: files.some(f => f.includes('test') || f.includes('spec')),
      hasManifest: existsSync(join(skillPath, 'skill-manifest.yaml')),
      hasLockfile: existsSync(join(skillPath, 'package-lock.json')) ||
                   existsSync(join(skillPath, 'yarn.lock')) ||
                   existsSync(join(skillPath, 'pnpm-lock.yaml')),
    };
  }

  private listFiles(dir: string, depth = 0): string[] {
    if (depth > 64) throw new Error('Scan directory depth limit exceeded');
    const results: string[] = [];
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (['node_modules', '.git', 'dist'].includes(entry.name)) continue;
      const full = join(dir, entry.name);
      if (entry.isDirectory()) results.push(...this.listFiles(full, depth + 1));
      if (entry.isFile()) results.push(full);
    }
    return results;
  }
}

/**
 * ClawGuardian - Open-source security framework for AI agent skill ecosystems
 *
 * Static analysis and policy scoring for AI agent skills and plugins.
 *
 * @packageDocumentation
 */

export { ClawGuardian } from './scanner/guardian';
export { StaticAnalyzer } from './scanner/static';
export { PolicyEngine } from './policy/engine';
export { ManifestParser } from './policy/manifest';
export { TrustScorer } from './policy/scoring';
export { SarifReporter } from './reporting/sarif';

export type {
  ScanResult,
  Threat,
  ThreatSeverity,
  TrustScore,
  ScanConfig,
  PolicyConfig,
  CapabilityManifest,
  SkillMetadata,
  CompositionRisk,
} from './types';

import type { StageResult, TrustScore, SkillMetadata } from '../types';

export class TrustScorer {
  compute(stages: StageResult[], _metadata: SkillMetadata): TrustScore {
    const result = stages.find(stage => stage.stage === 'static');
    const score = result?.score ?? 0;
    return {
      overall: score,
      static: score,
      dynamic: 0,
      semantic: 0,
      composition: 0,
      dataflow: 0,
      factors: result ? [{
        name: 'static-analysis',
        score,
        weight: 1,
        reason: `${result.threats.length} static findings`,
      }] : [],
    };
  }
}

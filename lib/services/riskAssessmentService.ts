import type {
  CvssAssessment,
  EpssData,
  ExposureContext,
  KevAssessment,
  PriorityLevel,
  RiskPrioritization,
  VersionMatchStatus,
} from '@/lib/types/vulnerability';

const POLICY_VERSION = 'Transparent SOC Policy v1.0 (No Combined Score)';

/**
 * Prioritizes remediation strictly using separate official signals:
 * - CISA KEV status (confirmed active exploitation)
 * - FIRST EPSS probability (estimated 30-day exploitation probability)
 * - CVSS severity (technical impact/severity)
 * - Version match confidence & deployment exposure context
 *
 * NEVER computes or fabricates a combined CVSS + EPSS numeric score.
 */
export function assessRiskPriority(params: {
  primaryCvss: CvssAssessment | null;
  epss: EpssData | null;
  kev: KevAssessment;
  versionMatchStatus: VersionMatchStatus;
  exposureContext?: ExposureContext;
}): RiskPrioritization {
  const exposureContext: ExposureContext = params.exposureContext ?? 'unknown';
  const severity = params.primaryCvss?.severity ?? null;
  const epssPct = params.epss?.probabilityPercent ?? null;
  const reasons: string[] = [];

  let priority: PriorityLevel = 'Low';

  if (params.kev.listed) {
    priority = 'Critical';
    reasons.push(
      `Listed in CISA KEV catalog (active exploitation confirmed; due date ${params.kev.entry?.dueDate ?? 'check CISA'}).`
    );
  } else if (epssPct !== null && epssPct >= 50) {
    priority = 'Critical';
    reasons.push(
      `High FIRST EPSS exploitation probability (${epssPct.toFixed(3)}%, >= 50% threshold).`
    );
  } else if (severity === 'CRITICAL') {
    priority = exposureContext === 'isolated' ? 'High' : 'Critical';
    reasons.push(
      `CVSS ${params.primaryCvss?.version} severity is CRITICAL (${params.primaryCvss?.baseScore}/10 from ${params.primaryCvss?.source}).`
    );
    if (exposureContext === 'isolated') {
      reasons.push('Downgraded from Critical to High priority due to isolated exposure context.');
    }
  } else if (epssPct !== null && epssPct >= 15) {
    priority = 'High';
    reasons.push(
      `Elevated FIRST EPSS exploitation probability (${epssPct.toFixed(3)}%, >= 15% threshold).`
    );
  } else if (severity === 'HIGH') {
    priority = exposureContext === 'internet-facing' ? 'High' : 'High';
    reasons.push(
      `CVSS ${params.primaryCvss?.version} severity is HIGH (${params.primaryCvss?.baseScore}/10 from ${params.primaryCvss?.source}).`
    );
  } else if (severity === 'MEDIUM') {
    priority = exposureContext === 'internet-facing' && epssPct !== null && epssPct >= 5 ? 'High' : 'Medium';
    reasons.push(
      `CVSS ${params.primaryCvss?.version} severity is MEDIUM (${params.primaryCvss?.baseScore}/10 from ${params.primaryCvss?.source}).`
    );
  } else if (severity === 'LOW' || severity === 'NONE') {
    priority = 'Low';
    reasons.push(
      `CVSS ${params.primaryCvss?.version} severity is ${severity} (${params.primaryCvss?.baseScore}/10).`
    );
  } else {
    priority = epssPct !== null && epssPct >= 5 ? 'Medium' : 'Low';
    reasons.push('CVSS not available from NVD yet; prioritize using EPSS, KEV, and vendor advisories.');
  }

  // Add context notes without fabricating a blended score.
  if (params.kev.listed === false) {
    reasons.push('Not listed in CISA KEV (does not prove absence of exploitation).');
  }

  if (epssPct === null) {
    reasons.push('EPSS data unavailable from FIRST; missing probability is not treated as 0%.');
  } else if (epssPct < 15 && !params.kev.listed) {
    reasons.push(`FIRST EPSS probability is ${epssPct.toFixed(3)}% (${params.epss?.percentile.toFixed(1)}th percentile).`);
  }

  if (params.versionMatchStatus === 'confirmed') {
    reasons.push('Queried product version is confirmed inside an NVD vulnerable CPE range.');
  } else if (params.versionMatchStatus === 'potential') {
    reasons.push('Potential match only — confirm exact deployed version and configuration before escalating remediation.');
  } else {
    reasons.push('Version applicability is unverified against NVD CPE ranges; manual validation required.');
  }

  if (exposureContext === 'internet-facing') {
    reasons.push('Exposure context set to internet-facing, increasing operational urgency.');
  } else if (exposureContext === 'internal') {
    reasons.push('Exposure context set to internal network.');
  } else if (exposureContext === 'isolated') {
    reasons.push('Exposure context set to isolated / air-gapped environment.');
  }

  const recommendedSla =
    priority === 'Critical'
      ? params.kev.listed && params.kev.entry?.dueDate
        ? `Immediate (CISA KEV due ${params.kev.entry.dueDate})`
        : '24–72 hours (or immediate mitigation)'
      : priority === 'High'
        ? '7–14 days'
        : priority === 'Medium'
          ? '30–60 days'
          : '90 days / standard patch cycle';

  return {
    priority,
    policyVersion: POLICY_VERSION,
    reasons,
    recommendedSla,
    inputs: {
      cvssVersion: params.primaryCvss?.version ?? null,
      cvssScore: params.primaryCvss?.baseScore ?? null,
      cvssSeverity: severity,
      cvssSource: params.primaryCvss?.source ?? null,
      epssProbabilityPercent: epssPct,
      epssPercentile: params.epss?.percentile ?? null,
      epssDate: params.epss?.date ?? null,
      kevListed: params.kev.listed,
      versionMatchStatus: params.versionMatchStatus,
      exposureContext,
    },
    disclaimer:
      'CVSS (severity/impact), EPSS (exploitation probability), and KEV (confirmed exploitation) measure distinct dimensions and are never combined into a synthetic score.',
  };
}

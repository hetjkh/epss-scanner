import { NextResponse } from 'next/server';
import { extractCvssAssessments, fetchNvdCveById } from '@/lib/services/nvdService';
import { getCvssSummary } from '@/lib/services/vulnerabilityService';
import { isCveId, normalizeCveId } from '@/lib/utils';

export async function GET(
  _request: Request,
  context: { params: Promise<{ id: string }> }
) {
  const { id } = await context.params;
  if (!isCveId(id)) {
    return NextResponse.json({ error: `Invalid CVE ID format: "${id}".` }, { status: 400 });
  }

  const cveId = normalizeCveId(id);
  try {
    const nvd = await fetchNvdCveById(cveId);
    if (!nvd) {
      return NextResponse.json({ error: `CVE ${cveId} not found in NVD.` }, { status: 404 });
    }
    const assessments = extractCvssAssessments(nvd.cve);
    return NextResponse.json({
      cveId,
      lastModified: nvd.cve.lastModified,
      fetchedAt: nvd.fetchedAt,
      ...getCvssSummary(assessments),
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Failed to fetch CVSS data';
    return NextResponse.json({ error: message }, { status: 502 });
  }
}

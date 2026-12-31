import { NextResponse } from 'next/server';
import { checkKevForCve } from '@/lib/services/kevService';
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
  const assessment = await checkKevForCve(cveId);
  return NextResponse.json({
    cve: cveId,
    ...assessment,
  });
}

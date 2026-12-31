import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { searchVulnerabilities } from '@/lib/services/vulnerabilityService';
import type { ExposureContext } from '@/lib/types/vulnerability';

const SearchSchema = z.object({
  q: z.string().min(1).max(200),
  vendor: z.string().max(100).optional(),
  product: z.string().max(120).optional(),
  version: z.string().max(80).optional(),
  exposure: z.enum(['internet-facing', 'internal', 'isolated', 'unknown']).optional(),
  limit: z.coerce.number().int().min(1).max(100).optional(),
});

export async function GET(request: NextRequest) {
  const sp = request.nextUrl.searchParams;
  const parsed = SearchSchema.safeParse({
    q: sp.get('q') ?? '',
    vendor: sp.get('vendor') ?? undefined,
    product: sp.get('product') ?? undefined,
    version: sp.get('version') ?? undefined,
    exposure: (sp.get('exposure') ?? 'unknown') as ExposureContext,
    limit: sp.get('limit') ?? undefined,
  });

  if (!parsed.success) {
    return NextResponse.json(
      { error: 'Invalid search parameters', details: parsed.error.flatten().fieldErrors },
      { status: 400 }
    );
  }

  try {
    const result = await searchVulnerabilities({
      query: parsed.data.q,
      vendor: parsed.data.vendor,
      product: parsed.data.product,
      version: parsed.data.version,
      exposureContext: parsed.data.exposure,
      resultsPerPage: parsed.data.limit ?? 60,
    });
    return NextResponse.json(result);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Failed to query vulnerability databases';
    return NextResponse.json({ error: message }, { status: 502 });
  }
}

import React, { Suspense } from 'react';
import { SearchWorkspace } from '@/components/search/SearchWorkspace';
import { Card, CardContent } from '@/components/ui/primitives';

export default function DashboardPage() {
  return (
    <Suspense
      fallback={
        <Card>
          <CardContent className="p-8 text-base text-[var(--text-muted)]">
            Loading vulnerability intelligence workspace...
          </CardContent>
        </Card>
      }
    >
      <SearchWorkspace
        heading="Security Risk Dashboard"
        subheading="Enter any software name, version, or CVE ID below. Vulnerabilities appear first in plain language, followed by visual risk charts."
      />
    </Suspense>
  );
}

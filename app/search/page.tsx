import React, { Suspense } from 'react';
import { SearchWorkspace } from '@/components/search/SearchWorkspace';
import { Card, CardContent } from '@/components/ui/primitives';

export default function SearchPage() {
  return (
    <Suspense
      fallback={
        <Card>
          <CardContent className="p-8 text-sm text-zinc-400">
            Loading search workspace...
          </CardContent>
        </Card>
      }
    >
      <SearchWorkspace />
    </Suspense>
  );
}

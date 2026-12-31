import type { Metadata } from 'next';
import { Inter, JetBrains_Mono, Space_Grotesk } from 'next/font/google';
import './globals.css';
import { AppShell } from '@/components/layout/AppShell';
import { ThemeProvider } from '@/components/theme/ThemeProvider';
import { FrameworkSettingsProvider } from '@/components/settings/FrameworkSettingsProvider';

const inter = Inter({
  variable: '--font-inter',
  subsets: ['latin'],
});

const spaceGrotesk = Space_Grotesk({
  variable: '--font-space-grotesk',
  subsets: ['latin'],
  weight: ['500', '600', '700'],
});

const jetbrainsMono = JetBrains_Mono({
  variable: '--font-jetbrains-mono',
  subsets: ['latin'],
});

export const metadata: Metadata = {
  title: 'VulnIntel — Vulnerability Intelligence & Risk Assessment',
  description:
    'Search software products, versions, or CVE IDs to understand security risks clearly using official NVD, FIRST EPSS, CISA KEV, and MITRE CWE data.',
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html
      lang="en"
      data-theme="dark"
      className={`${inter.variable} ${spaceGrotesk.variable} ${jetbrainsMono.variable} dark h-full antialiased`}
      suppressHydrationWarning
    >
      <body className="min-h-full bg-[var(--bg-primary)] text-[var(--text-primary)]">
        <ThemeProvider>
          <FrameworkSettingsProvider>
            <AppShell>{children}</AppShell>
          </FrameworkSettingsProvider>
        </ThemeProvider>
      </body>
    </html>
  );
}

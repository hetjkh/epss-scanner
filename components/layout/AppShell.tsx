'use client';

import React, { Suspense, useState } from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import {
  Activity,
  AlertOctagon,
  BellRing,
  Bug,
  FileBarChart2,
  History,
  LayoutDashboard,
  Menu,
  Moon,
  Settings,
  Shield,
  Sun,
  X,
} from 'lucide-react';
import { cn } from '@/lib/utils';
import { useTheme } from '@/components/theme/ThemeProvider';
import { useFrameworkSettings } from '@/components/settings/FrameworkSettingsProvider';

const NAV_ITEMS = [
  { href: '/', label: 'Dashboard', icon: LayoutDashboard },
  { href: '/alerts', label: 'Alerts', icon: BellRing },
  { href: '/epss', label: 'EPSS Likelihood', icon: Activity },
  { href: '/cwe', label: 'Weaknesses', icon: Bug },
  { href: '/kev', label: 'Active Exploits', icon: AlertOctagon },
  { href: '/history', label: 'History', icon: History },
  { href: '/reports', label: 'Reports', icon: FileBarChart2 },
  { href: '/settings', label: 'Settings', icon: Settings },
];

function SidebarNav({ onNavigate }: { onNavigate?: () => void }) {
  const pathname = usePathname();
  const { settings } = useFrameworkSettings();

  const visibleItems = NAV_ITEMS.filter((item) => {
    if (item.href === '/history' && !settings.showHistory) return false;
    if (item.href === '/reports' && !settings.showReports) return false;
    return true;
  });

  const isActive = (href: string) => {
    if (href === '/') return pathname === '/';
    return pathname === href || pathname.startsWith(`${href}/`);
  };

  return (
    <nav className="flex-1 overflow-y-auto px-3.5 py-5 space-y-1">
      {visibleItems.map((item) => {
        const Icon = item.icon;
        const active = isActive(item.href);
        return (
          <Link
            key={item.href}
            href={item.href}
            onClick={onNavigate}
            className={cn(
              'flex items-center gap-3 rounded-2xl px-4 py-2.5 text-[15px] font-medium transition-all duration-150',
              active
                ? 'bg-[var(--btn-primary-bg)] text-[var(--btn-primary-text)] font-semibold shadow-sm'
                : 'text-[var(--text-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]'
            )}
          >
            <Icon className="h-[18px] w-[18px] shrink-0" />
            <span>{item.label}</span>
          </Link>
        );
      })}
    </nav>
  );
}

function ThemeToggleButton() {
  const { theme, toggleTheme } = useTheme();
  return (
    <button
      type="button"
      onClick={toggleTheme}
      className="flex w-full items-center justify-between rounded-2xl border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-4 py-2.5 text-sm font-medium text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition-colors cursor-pointer"
      aria-label="Toggle light and dark mode"
    >
      <span className="flex items-center gap-2.5">
        {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
        {theme === 'dark' ? 'Light Mode' : 'Dark Mode'}
      </span>
      <span className="text-[11px] uppercase tracking-wider text-[var(--text-muted)]">
        {theme}
      </span>
    </button>
  );
}

export function AppShell({ children }: { children: React.ReactNode }) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const { theme, toggleTheme } = useTheme();

  return (
    <div className="min-h-screen text-[var(--text-primary)] flex">
      {/* Frosted Glass Desktop Sidebar */}
      <aside className="hidden lg:flex lg:w-60 lg:flex-col lg:fixed lg:inset-y-0 border-r border-[var(--border-subtle)] glass-sidebar no-print">
        <Link
          href="/"
          className="flex items-center gap-3 px-5 h-18 border-b border-[var(--border-subtle)]"
        >
          <div className="flex h-10 w-10 items-center justify-center rounded-2xl bg-[var(--btn-primary-bg)] text-[var(--btn-primary-text)] shadow-sm">
            <Shield className="h-5 w-5" />
          </div>
          <div>
            <div className="text-base font-bold tracking-tight font-heading text-[var(--text-primary)]">
              VulnIntel
            </div>
            <div className="text-xs text-[var(--text-muted)]">Security Risk Hub</div>
          </div>
        </Link>

        <Suspense fallback={<div className="flex-1 px-3 py-4" />}>
          <SidebarNav />
        </Suspense>

        <div className="p-4 pb-12 border-t border-[var(--border-subtle)]">
          <ThemeToggleButton />
        </div>
      </aside>

      {/* Mobile Frosted Header */}
      <div className="lg:hidden fixed top-0 inset-x-0 z-40 h-16 flex items-center justify-between px-4 border-b border-[var(--border-subtle)] glass-sidebar no-print">
        <Link href="/" className="flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-[var(--btn-primary-bg)] text-[var(--btn-primary-text)]">
            <Shield className="h-4 w-4" />
          </div>
          <span className="text-base font-bold font-heading text-[var(--text-primary)]">
            VulnIntel
          </span>
        </Link>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={toggleTheme}
            className="p-2.5 rounded-xl text-[var(--text-primary)] hover:bg-[var(--bg-hover)] cursor-pointer"
            aria-label="Toggle theme"
          >
            {theme === 'dark' ? <Sun className="h-5 w-5" /> : <Moon className="h-5 w-5" />}
          </button>
          <button
            type="button"
            onClick={() => setMobileOpen((v) => !v)}
            className="p-2.5 rounded-xl text-[var(--text-primary)] hover:bg-[var(--bg-hover)] cursor-pointer"
            aria-label="Toggle navigation"
          >
            {mobileOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
          </button>
        </div>
      </div>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="lg:hidden fixed inset-0 z-30 flex no-print">
          <div
            className="fixed inset-0 bg-black/60 backdrop-blur-sm"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="relative z-10 w-64 max-w-[82vw] glass-sidebar border-r border-[var(--border-subtle)] pt-18 pb-6 flex flex-col">
            <Suspense fallback={<div className="flex-1 px-3 py-4" />}>
              <SidebarNav onNavigate={() => setMobileOpen(false)} />
            </Suspense>
          </aside>
        </div>
      )}

      {/* Full-width Main Content */}
      <main className="flex-1 lg:pl-60 pt-18 lg:pt-0 min-w-0">
        <div className="w-full px-5 sm:px-8 lg:px-10 py-7 lg:py-9">
          {children}
        </div>
      </main>
    </div>
  );
}

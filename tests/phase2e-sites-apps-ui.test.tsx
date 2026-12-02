// @vitest-environment jsdom
import React from 'react';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { WorkspaceSidebar } from '../src/components/layout/SidebarNav';
import { GUIDED_NAV_SECTIONS, NAV_SECTIONS, getNavSectionsForMode } from '../src/components/layout/navigation';
import { getSavedExperienceMode, saveExperienceMode } from '../src/lib/preferences';
import type { AuthUser } from '../src/types/api';

const TEST_USER: AuthUser = {
  id: 'user-2e',
  email: 'builder@clareos.dev',
  fullName: 'App Builder',
  role: 'developer',
  mfaEnabled: false,
  mfaVerified: true,
  emailVerified: true,
  organizationId: 'org-2e',
  organizationName: 'Acme Sites',
  organizationSlug: 'acme-sites',
};

describe('Phase 2E — Navigation Information Architecture & Guided/Developer Experience Modes', () => {
  beforeEach(() => {
    localStorage.clear();
  });

  afterEach(() => {
    cleanup();
    localStorage.clear();
  });

  it('defaults to guided mode and persists experience mode preference', () => {
    expect(getSavedExperienceMode()).toBe('guided');
    saveExperienceMode('developer');
    expect(getSavedExperienceMode()).toBe('developer');
    saveExperienceMode('guided');
    expect(getSavedExperienceMode()).toBe('guided');
  });

  it('organizes Guided mode around the 8 conceptual hubs while preserving Developer mode sections', () => {
    const guided = getNavSectionsForMode('guided');
    expect(guided).toEqual(GUIDED_NAV_SECTIONS);
    expect(guided.map((s) => s.title)).toEqual([
      'Home',
      'Sites & Apps',
      'Domains & Routing',
      'Releases',
      'Monitoring & Logs',
      'Edge Security & AI',
      'Workspace',
      'Help & Docs',
    ]);

    const developer = getNavSectionsForMode('developer');
    expect(developer).toEqual(NAV_SECTIONS);
    expect(developer.some((s) => s.items.some((i) => i.id === 'sites_apps'))).toBe(true);
  });

  it('renders Guided vs Developer sections in WorkspaceSidebar and invokes mode toggle', () => {
    const onChangeExperienceMode = vi.fn();

    const { rerender } = render(
      <WorkspaceSidebar
        user={TEST_USER}
        organizations={[]}
        switchingOrg={false}
        sidebarMode="expanded"
        experienceMode="guided"
        mobileMenuOpen={false}
        tabletRailCollapsed={false}
        activeTab="sites_apps"
        activeDocPath="README.md"
        favorites={[]}
        collapsedSections={{}}
        activeNotificationCount={0}
        themePreference="system"
        getNavItemCount={() => null}
        onUpdateSidebarMode={vi.fn()}
        onChangeExperienceMode={onChangeExperienceMode}
        onOpenMobileMenu={vi.fn()}
        onCloseMobileMenu={vi.fn()}
        onToggleTabletRail={vi.fn()}
        onOpenPalette={vi.fn()}
        onOpenNotifications={vi.fn()}
        onSwitchOrg={vi.fn()}
        onToggleSection={vi.fn()}
        onSetAllSectionsCollapsed={vi.fn()}
        onNavigateTab={vi.fn()}
        onOpenDoc={vi.fn()}
        onToggleFavorite={vi.fn()}
        onChangeTheme={vi.fn()}
        onLogout={vi.fn()}
      />
    );

    expect(screen.getAllByRole('button', { name: /domains & routing/i }).length).toBeGreaterThan(0);
    expect(screen.getAllByRole('button', { name: /monitoring & logs/i }).length).toBeGreaterThan(0);

    const devButton = screen.getAllByRole('button', { name: /^developer$/i })[0];
    fireEvent.click(devButton);
    expect(onChangeExperienceMode).toHaveBeenCalledWith('developer');

    rerender(
      <WorkspaceSidebar
        user={TEST_USER}
        organizations={[]}
        switchingOrg={false}
        sidebarMode="expanded"
        experienceMode="developer"
        mobileMenuOpen={false}
        tabletRailCollapsed={false}
        activeTab="sites_apps"
        activeDocPath="README.md"
        favorites={[]}
        collapsedSections={{}}
        activeNotificationCount={0}
        themePreference="system"
        getNavItemCount={() => null}
        onUpdateSidebarMode={vi.fn()}
        onChangeExperienceMode={onChangeExperienceMode}
        onOpenMobileMenu={vi.fn()}
        onCloseMobileMenu={vi.fn()}
        onToggleTabletRail={vi.fn()}
        onOpenPalette={vi.fn()}
        onOpenNotifications={vi.fn()}
        onSwitchOrg={vi.fn()}
        onToggleSection={vi.fn()}
        onSetAllSectionsCollapsed={vi.fn()}
        onNavigateTab={vi.fn()}
        onOpenDoc={vi.fn()}
        onToggleFavorite={vi.fn()}
        onChangeTheme={vi.fn()}
        onLogout={vi.fn()}
      />
    );

    expect(screen.getAllByRole('button', { name: /compute & edge code/i }).length).toBeGreaterThan(0);
  });
});

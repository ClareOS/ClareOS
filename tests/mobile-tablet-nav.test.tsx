// @vitest-environment jsdom
import React from 'react';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  MobileBottomNavbar,
  MobileTabletDrawer,
  MobileTabletHeader,
  TabletSidebarRail,
} from '../src/components/layout/MobileTabletNav';
import { NAV_SECTIONS } from '../src/components/layout/navigation';
import {
  getSavedTabletRailCollapsed,
  loadCollapsedSections,
  saveCollapsedSections,
  saveTabletRailCollapsed,
} from '../src/lib/preferences';
import type { AuthUser } from '../src/types/api';

const USER: AuthUser = {
  id: 'user-1',
  email: 'ops@clareos.dev',
  fullName: 'Clare Operator',
  role: 'super_admin',
  mfaEnabled: true,
  mfaVerified: true,
  emailVerified: true,
  organizationId: 'org-1',
  organizationName: 'Acme Edge',
  organizationSlug: 'acme-edge',
};

describe('Mobile & Tablet Collapsible Sidebar Navigation', () => {
  beforeEach(() => {
    localStorage.clear();
  });

  afterEach(() => {
    cleanup();
    localStorage.clear();
  });

  it('persists collapsed section and tablet rail preferences safely', () => {
    expect(loadCollapsedSections()).toEqual({});
    expect(getSavedTabletRailCollapsed()).toBe(false);

    saveCollapsedSections({ compute: true, delivery: true });
    saveTabletRailCollapsed(true);

    expect(loadCollapsedSections()).toEqual({ compute: true, delivery: true });
    expect(getSavedTabletRailCollapsed()).toBe(true);
  });

  it('supports collapsible accordion sections and expand/collapse all in MobileTabletDrawer', () => {
    const onToggleSection = vi.fn();
    const onSetAllSectionsCollapsed = vi.fn();
    const onNavigateTab = vi.fn();
    const onClose = vi.fn();

    render(
      <MobileTabletDrawer
        open={true}
        user={USER}
        organizations={[]}
        switchingOrg={false}
        activeTab="overview"
        activeDocPath="README.md"
        favorites={[]}
        collapsedSections={{ compute: true }}
        activeNotificationCount={2}
        themePreference="system"
        getNavItemCount={() => null}
        onClose={onClose}
        onOpenPalette={vi.fn()}
        onOpenNotifications={vi.fn()}
        onSwitchOrg={vi.fn()}
        onToggleSection={onToggleSection}
        onSetAllSectionsCollapsed={onSetAllSectionsCollapsed}
        onNavigateTab={onNavigateTab}
        onOpenDoc={vi.fn()}
        onToggleFavorite={vi.fn()}
        onChangeTheme={vi.fn()}
        onLogout={vi.fn()}
      />
    );

    // Light and dark BrandWordmark images both exist in the centered header
    const logos = screen.getAllByAltText('Clare-OS');
    expect(logos.length).toBe(2);

    // Control Plane section is expanded, Compute & Edge Code is collapsed
    const controlHeader = screen.getByRole('button', { name: /control plane/i });
    const computeHeader = screen.getByRole('button', { name: /compute & edge code/i });
    expect(controlHeader.getAttribute('aria-expanded')).toBe('true');
    expect(computeHeader.getAttribute('aria-expanded')).toBe('false');

    // Collapsed section hides its items
    expect(screen.queryByRole('button', { name: /^workers$/i })).toBeNull();

    // Toggling section header triggers section callback
    fireEvent.click(computeHeader);
    expect(onToggleSection).toHaveBeenCalledWith('compute');

    // Collapse all toggles remaining sections
    fireEvent.click(screen.getByRole('button', { name: /collapse all/i }));
    expect(onSetAllSectionsCollapsed).toHaveBeenCalledWith(true);

    // Clicking an item navigates and closes drawer
    fireEvent.click(screen.getByRole('button', { name: /^cloudflare accounts$/i }));
    expect(onNavigateTab).toHaveBeenCalledWith('accounts');
    expect(onClose).toHaveBeenCalled();
  });

  it('shows Expand all when every drawer section is collapsed', () => {
    const allCollapsed = Object.fromEntries(NAV_SECTIONS.map((s) => [s.id, true]));
    const onSetAllSectionsCollapsed = vi.fn();

    render(
      <MobileTabletDrawer
        open={true}
        user={USER}
        organizations={[]}
        switchingOrg={false}
        activeTab="workers"
        activeDocPath="README.md"
        favorites={[]}
        collapsedSections={allCollapsed}
        activeNotificationCount={0}
        themePreference="dark"
        getNavItemCount={() => null}
        onClose={vi.fn()}
        onOpenPalette={vi.fn()}
        onOpenNotifications={vi.fn()}
        onSwitchOrg={vi.fn()}
        onToggleSection={vi.fn()}
        onSetAllSectionsCollapsed={onSetAllSectionsCollapsed}
        onNavigateTab={vi.fn()}
        onOpenDoc={vi.fn()}
        onChangeTheme={vi.fn()}
        onLogout={vi.fn()}
      />
    );

    const expandAllBtn = screen.getByRole('button', { name: /expand all/i });
    fireEvent.click(expandAllBtn);
    expect(onSetAllSectionsCollapsed).toHaveBeenCalledWith(false);
  });

  it('renders TabletSidebarRail when not collapsed and handles expand/collapse actions', () => {
    const onExpandMenu = vi.fn();
    const onCollapseRail = vi.fn();
    const onNavigateTab = vi.fn();

    const { rerender } = render(
      <TabletSidebarRail
        user={USER}
        activeTab="overview"
        activeNotificationCount={1}
        themePreference="light"
        collapsed={false}
        onExpandMenu={onExpandMenu}
        onCollapseRail={onCollapseRail}
        onOpenPalette={vi.fn()}
        onOpenNotifications={vi.fn()}
        onNavigateTab={onNavigateTab}
        onChangeTheme={vi.fn()}
        onLogout={vi.fn()}
      />
    );

    fireEvent.click(screen.getByRole('button', { name: /expand collapsible sidebar menu/i }));
    expect(onExpandMenu).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole('button', { name: /hide tablet sidebar rail/i }));
    expect(onCollapseRail).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole('button', { name: /^workers$/i }));
    expect(onNavigateTab).toHaveBeenCalledWith('workers');

    rerender(
      <TabletSidebarRail
        user={USER}
        activeTab="overview"
        activeNotificationCount={1}
        themePreference="light"
        collapsed={true}
        onExpandMenu={onExpandMenu}
        onCollapseRail={onCollapseRail}
        onOpenPalette={vi.fn()}
        onOpenNotifications={vi.fn()}
        onNavigateTab={onNavigateTab}
        onChangeTheme={vi.fn()}
        onLogout={vi.fn()}
      />
    );
    expect(screen.queryByLabelText('Tablet collapsible sidebar')).toBeNull();
  });

  it('renders compact MobileTabletHeader and MobileBottomNavbar triggers', () => {
    const onToggleTabletRail = vi.fn();
    const onOpenMenu = vi.fn();

    render(
      <>
        <MobileTabletHeader
          user={USER}
          organizations={[]}
          switchingOrg={false}
          activeTab="proxy"
          activeNotificationCount={3}
          themePreference="system"
          tabletRailCollapsed={true}
          onToggleTabletRail={onToggleTabletRail}
          onOpenMenu={onOpenMenu}
          onOpenPalette={vi.fn()}
          onOpenNotifications={vi.fn()}
          onSwitchOrg={vi.fn()}
          onNavigateTab={vi.fn()}
          onOpenDoc={vi.fn()}
          onChangeTheme={vi.fn()}
        />
        <MobileBottomNavbar
          activeTab="proxy"
          mobileMenuOpen={false}
          getNavItemCount={() => null}
          onNavigateTab={vi.fn()}
          onOpenMenu={onOpenMenu}
        />
      </>
    );

    fireEvent.click(screen.getByRole('button', { name: /show tablet sidebar rail/i }));
    expect(onToggleTabletRail).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole('button', { name: /open workspace sidebar menu/i }));
    expect(onOpenMenu).toHaveBeenCalledTimes(1);

    expect(screen.getByText('Worker Proxy')).toBeTruthy();
  });
});

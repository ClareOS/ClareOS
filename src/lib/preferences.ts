export type SidebarMode = 'expanded' | 'collapsed' | 'hidden';

export type WorkspaceItemKind = 'page' | 'account' | 'project' | 'worker' | 'doc';

export interface SavedWorkspaceItem {
  id: string;
  kind: WorkspaceItemKind;
  label: string;
  subtitle?: string;
  targetTab: string;
  docPath?: string;
  timestamp: number;
}

const SIDEBAR_MODE_KEY = 'wm_sidebar_mode';
const LEGACY_SIDEBAR_COLLAPSED_KEY = 'wm_sidebar_collapsed';

export function getSavedSidebarMode(): SidebarMode {
  if (typeof window === 'undefined') return 'expanded';
  const saved = window.localStorage.getItem(SIDEBAR_MODE_KEY);
  if (saved === 'expanded' || saved === 'collapsed' || saved === 'hidden') {
    return saved;
  }
  const legacyCollapsed = window.localStorage.getItem(LEGACY_SIDEBAR_COLLAPSED_KEY);
  if (legacyCollapsed === 'true') return 'collapsed';
  return 'expanded';
}

export function saveSidebarMode(mode: SidebarMode): void {
  if (typeof window === 'undefined') return;
  window.localStorage.setItem(SIDEBAR_MODE_KEY, mode);
  window.localStorage.setItem(LEGACY_SIDEBAR_COLLAPSED_KEY, String(mode === 'collapsed'));
}

function getPrefsScope(orgId?: string): string {
  return orgId ? `org:${orgId}` : 'global';
}

export function loadFavorites(orgId?: string): SavedWorkspaceItem[] {
  if (typeof window === 'undefined') return [];
  try {
    const raw = window.localStorage.getItem(`wm_favorites:${getPrefsScope(orgId)}`);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveFavorites(items: SavedWorkspaceItem[], orgId?: string): void {
  if (typeof window === 'undefined') return;
  window.localStorage.setItem(`wm_favorites:${getPrefsScope(orgId)}`, JSON.stringify(items.slice(0, 24)));
}

export function loadRecentItems(orgId?: string): SavedWorkspaceItem[] {
  if (typeof window === 'undefined') return [];
  try {
    const raw = window.localStorage.getItem(`wm_recent:${getPrefsScope(orgId)}`);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveRecentItems(items: SavedWorkspaceItem[], orgId?: string): void {
  if (typeof window === 'undefined') return;
  window.localStorage.setItem(`wm_recent:${getPrefsScope(orgId)}`, JSON.stringify(items.slice(0, 12)));
}

export function isOnboardingDismissed(orgId?: string): boolean {
  if (typeof window === 'undefined') return false;
  return window.localStorage.getItem(`wm_onboarding_dismissed:${getPrefsScope(orgId)}`) === 'true';
}

export function setOnboardingDismissed(dismissed: boolean, orgId?: string): void {
  if (typeof window === 'undefined') return;
  window.localStorage.setItem(`wm_onboarding_dismissed:${getPrefsScope(orgId)}`, String(dismissed));
}

const COLLAPSED_SECTIONS_KEY = 'wm_collapsed_sections';
const TABLET_RAIL_COLLAPSED_KEY = 'wm_tablet_rail_collapsed';

export function loadCollapsedSections(): Record<string, boolean> {
  if (typeof window === 'undefined') return {};
  try {
    const raw = window.localStorage.getItem(COLLAPSED_SECTIONS_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, boolean>)
      : {};
  } catch {
    return {};
  }
}

export function saveCollapsedSections(sections: Record<string, boolean>): void {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.setItem(COLLAPSED_SECTIONS_KEY, JSON.stringify(sections));
  } catch {
    // Ignore storage quota errors
  }
}

export function getSavedTabletRailCollapsed(): boolean {
  if (typeof window === 'undefined') return false;
  return window.localStorage.getItem(TABLET_RAIL_COLLAPSED_KEY) === 'true';
}

export function saveTabletRailCollapsed(collapsed: boolean): void {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.setItem(TABLET_RAIL_COLLAPSED_KEY, String(collapsed));
  } catch {
    // Ignore storage quota errors
  }
}

export type ExperienceMode = 'guided' | 'developer';

const EXPERIENCE_MODE_KEY = 'wm_experience_mode';

export function getSavedExperienceMode(): ExperienceMode {
  if (typeof window === 'undefined') return 'guided';
  const saved = window.localStorage.getItem(EXPERIENCE_MODE_KEY);
  if (saved === 'guided' || saved === 'developer') {
    return saved;
  }
  return 'guided';
}

export function saveExperienceMode(mode: ExperienceMode): void {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.setItem(EXPERIENCE_MODE_KEY, mode);
  } catch {
    // Ignore storage quota errors
  }
}

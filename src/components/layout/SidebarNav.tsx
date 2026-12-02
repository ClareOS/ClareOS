import {
  Bell,
  ChevronDown,
  ChevronRight,
  Command,
  HelpCircle,
  LogOut,
  PanelLeftClose,
  PanelLeftOpen,
  Search,
  Settings,
  Shield,
  Star,
  X,
} from 'lucide-react';
import type { ExperienceMode, SavedWorkspaceItem, SidebarMode } from '../../lib/preferences';
import type { ThemePreference } from '../../lib/theme';
import type { AgencySwitchableClient, AuthUser, OrganizationMembership } from '../../types/api';
import { BrandMark, BrandWordmark } from '../ui/BrandMark';
import { ThemeSwitcher } from '../ui/ThemeSwitcher';
import { MobileTabletDrawer, TabletSidebarRail } from './MobileTabletNav';
import { getInitials, getNavSectionsForMode, type NavTab } from './navigation';

interface SidebarNavItemsProps {
  activeTab: NavTab;
  activeDocPath: string;
  compactRail: boolean;
  experienceMode: ExperienceMode;
  favorites: SavedWorkspaceItem[];
  collapsedSections: Record<string, boolean>;
  getNavItemCount: (id: NavTab) => number | null;
  onToggleSection: (sectionId: string) => void;
  onNavigateTab: (tab: NavTab) => void;
  onOpenDoc: (docPath: string) => void;
  onToggleFavorite: (entry: Omit<SavedWorkspaceItem, 'timestamp'>) => void;
}

function SidebarNavItems({
  activeTab,
  activeDocPath,
  compactRail,
  experienceMode,
  favorites,
  collapsedSections,
  getNavItemCount,
  onToggleSection,
  onNavigateTab,
  onOpenDoc,
  onToggleFavorite,
}: SidebarNavItemsProps) {
  const sections = getNavSectionsForMode(experienceMode);
  return (
    <nav
      aria-label="Workspace navigation"
      className={`flex-1 min-h-[140px] overflow-y-auto overscroll-contain no-scrollbar ${
        compactRail
          ? 'px-2 py-1.5 space-y-1 [@media(max-height:640px)]:py-1'
          : 'p-2.5 space-y-2.5 [@media(max-height:640px)]:py-1.5 [@media(max-height:640px)]:space-y-1.5'
      }`}
    >
      {!compactRail && favorites.length > 0 && (
        <div className="space-y-1 pb-2 border-b border-zinc-200/80 dark:border-zinc-800">
          <div className="px-2.5 py-1 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
            <Star className="w-3 h-3 fill-current text-orange-500" aria-hidden="true" />
            <span>Pinned</span>
          </div>
          <div className="space-y-0.5">
            {favorites.slice(0, 5).map((fav) => {
              const active = fav.docPath
                ? activeTab === 'docs' && activeDocPath === fav.docPath
                : activeTab === fav.targetTab;
              return (
                <div key={fav.id} className="group flex items-center gap-1">
                  <button
                    type="button"
                    onClick={() => {
                      if (fav.docPath) onOpenDoc(fav.docPath);
                      else onNavigateTab(fav.targetTab as NavTab);
                    }}
                    className={`flex-1 min-w-0 text-left px-2.5 py-1.5 rounded-lg text-xs font-medium truncate transition-colors ${
                      active
                        ? 'bg-zinc-100 dark:bg-zinc-800/85 text-zinc-950 dark:text-zinc-50 border border-zinc-200/80 dark:border-zinc-700/70'
                        : 'text-zinc-600 dark:text-zinc-400 hover:bg-zinc-100/70 dark:hover:bg-zinc-900 hover:text-zinc-950 dark:hover:text-zinc-100'
                    }`}
                  >
                    {fav.label}
                  </button>
                  <button
                    type="button"
                    aria-label={`Unpin ${fav.label}`}
                    onClick={() => onToggleFavorite(fav)}
                    className="opacity-0 group-hover:opacity-100 p-1 text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 transition-opacity shrink-0"
                  >
                    <X className="w-3 h-3" />
                  </button>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {sections.map((section, sectionIndex) => {
        const collapsed = !compactRail && Boolean(collapsedSections[section.id]);
        const SectionIcon = section.icon;
        return (
          <div key={section.id} className={compactRail ? 'space-y-0.5' : 'space-y-1'}>
            {!compactRail ? (
              <button
                type="button"
                aria-expanded={!collapsed}
                onClick={() => onToggleSection(section.id)}
                className="w-full flex items-center justify-between px-2.5 py-1 rounded-md text-[11px] font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-200 transition-colors"
              >
                <span className="flex items-center gap-1.5 truncate">
                  <SectionIcon className={`w-3 h-3 shrink-0 ${section.accentClass}`} aria-hidden="true" />
                  <span className="truncate">{section.title}</span>
                </span>
                {collapsed ? (
                  <ChevronRight className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                ) : (
                  <ChevronDown className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                )}
              </button>
            ) : (
              sectionIndex > 0 && (
                <div className="h-px w-6 mx-auto bg-zinc-200/85 dark:bg-zinc-800 my-1" />
              )
            )}

            {!collapsed && (
              <div className="space-y-0.5">
                {section.items.map((item) => {
                  const Icon = item.icon;
                  const active = activeTab === item.id;
                  const count = getNavItemCount(item.id);
                  const favId = `page:${item.id}`;
                  const pinned = favorites.some((f) => f.id === favId);

                  return (
                    <div
                      key={item.id}
                      className={`group flex items-center ${compactRail ? 'justify-center' : 'gap-0.5'}`}
                    >
                      <button
                        type="button"
                        aria-current={active ? 'page' : undefined}
                        aria-label={compactRail ? item.label : undefined}
                        onClick={() => onNavigateTab(item.id)}
                        className={`flex items-center rounded-lg text-xs font-medium transition-colors whitespace-nowrap ${
                          compactRail
                            ? 'w-10 h-7 justify-center px-0'
                            : 'flex-1 min-w-0 justify-between gap-2 px-2.5 py-1.5'
                        } ${
                          active
                            ? 'bg-zinc-100 dark:bg-zinc-800/85 text-zinc-950 dark:text-zinc-50 border border-zinc-200/80 dark:border-zinc-700/70'
                            : 'text-zinc-600 dark:text-zinc-400 hover:bg-zinc-100/70 dark:hover:bg-zinc-900 hover:text-zinc-950 dark:hover:text-zinc-100'
                        }`}
                      >
                        <span className="flex items-center gap-2.5 min-w-0">
                          <Icon
                            className={`w-4 h-4 shrink-0 ${
                              active ? 'text-orange-600 dark:text-orange-400' : section.accentClass
                            }`}
                            aria-hidden="true"
                          />
                          {!compactRail && <span className="truncate">{item.label}</span>}
                        </span>
                        {!compactRail && count !== null && (
                          <span
                            className={`font-mono tabular-nums text-[11px] shrink-0 ${
                              active ? 'text-zinc-700 dark:text-zinc-200' : 'text-zinc-400 dark:text-zinc-500'
                            }`}
                          >
                            {count}
                          </span>
                        )}
                      </button>
                      {!compactRail && item.id !== 'overview' && (
                        <button
                          type="button"
                          aria-label={pinned ? `Unpin ${item.label}` : `Pin ${item.label}`}
                          onClick={() =>
                            onToggleFavorite({
                              id: favId,
                              kind: 'page',
                              label: item.label,
                              targetTab: item.id,
                            })
                          }
                          className={`p-1 rounded transition-opacity shrink-0 ${
                            pinned
                              ? 'opacity-100 text-orange-500'
                              : 'opacity-0 group-hover:opacity-100 text-zinc-400 hover:text-orange-500'
                          }`}
                        >
                          <Star className={`w-3 h-3 ${pinned ? 'fill-current' : ''}`} />
                        </button>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        );
      })}
    </nav>
  );
}

interface WorkspaceSidebarProps {
  user: AuthUser;
  organizations: OrganizationMembership[];
  switchableClients?: AgencySwitchableClient[];
  switchingOrg: boolean;
  switchingClientContext?: boolean;
  sidebarMode: SidebarMode;
  experienceMode?: ExperienceMode;
  mobileMenuOpen: boolean;
  tabletRailCollapsed: boolean;
  activeTab: NavTab;
  activeDocPath: string;
  favorites: SavedWorkspaceItem[];
  collapsedSections: Record<string, boolean>;
  activeNotificationCount: number;
  themePreference: ThemePreference;
  getNavItemCount: (id: NavTab) => number | null;
  onUpdateSidebarMode: (next: SidebarMode) => void;
  onChangeExperienceMode?: (next: ExperienceMode) => void;
  onOpenMobileMenu: () => void;
  onCloseMobileMenu: () => void;
  onToggleTabletRail: () => void;
  onOpenPalette: () => void;
  onOpenNotifications: () => void;
  onSwitchOrg: (organizationId: string) => void;
  onSwitchClientContext?: (clientOrganizationId: string) => void;
  onClearClientContext?: () => void;
  onToggleSection: (sectionId: string) => void;
  onSetAllSectionsCollapsed: (collapsed: boolean) => void;
  onNavigateTab: (tab: NavTab) => void;
  onOpenDoc: (docPath: string) => void;
  onToggleFavorite: (entry: Omit<SavedWorkspaceItem, 'timestamp'>) => void;
  onChangeTheme: (next: ThemePreference) => void;
  onLogout: () => void;
}

export function WorkspaceSidebar({
  user,
  organizations,
  switchableClients = [],
  switchingOrg,
  switchingClientContext = false,
  sidebarMode,
  experienceMode = 'developer',
  mobileMenuOpen,
  tabletRailCollapsed,
  activeTab,
  activeDocPath,
  favorites,
  collapsedSections,
  activeNotificationCount,
  themePreference,
  getNavItemCount,
  onUpdateSidebarMode,
  onChangeExperienceMode,
  onOpenMobileMenu,
  onCloseMobileMenu,
  onToggleTabletRail,
  onOpenPalette,
  onOpenNotifications,
  onSwitchOrg,
  onSwitchClientContext,
  onClearClientContext,
  onToggleSection,
  onSetAllSectionsCollapsed,
  onNavigateTab,
  onOpenDoc,
  onToggleFavorite,
  onChangeTheme,
  onLogout,
}: WorkspaceSidebarProps) {
  const isSidebarCollapsed = sidebarMode === 'collapsed';
  const isSidebarHidden = sidebarMode === 'hidden';
  const userInitials = getInitials(user.fullName || user.email);

  return (
    <>
      {!isSidebarHidden && (
        <aside
          aria-label="Primary sidebar"
          className={`hidden lg:flex lg:flex-col lg:shrink-0 border-r border-zinc-200/90 dark:border-zinc-800 bg-white dark:bg-zinc-950 sticky top-0 h-screen h-dvh max-h-dvh overflow-y-auto no-scrollbar transition-[width] duration-200 ${
            isSidebarCollapsed ? 'lg:w-[72px]' : 'lg:w-64'
          }`}
        >
          <div
            className={`relative h-16 [@media(max-height:640px)]:h-14 border-b border-zinc-200/80 dark:border-zinc-800 flex items-center shrink-0 ${
              isSidebarCollapsed ? 'justify-center px-2' : 'justify-center px-10'
            }`}
          >
            <button
              type="button"
              onClick={() => onNavigateTab('overview')}
              aria-label="ClareOS Overview"
              className="flex items-center justify-center min-w-0"
            >
              {isSidebarCollapsed ? <BrandMark size="sm" /> : <BrandWordmark size="sidebar" />}
            </button>

            {!isSidebarCollapsed && (
              <div className="absolute right-2 top-1/2 -translate-y-1/2 flex flex-col items-center gap-0.5 shrink-0">
                <button
                  type="button"
                  onClick={() => onUpdateSidebarMode('collapsed')}
                  aria-label="Collapse sidebar to icons"
                  className="p-1 rounded-md text-zinc-400 hover:text-zinc-800 dark:hover:text-zinc-100 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors"
                >
                  <PanelLeftClose className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => onUpdateSidebarMode('hidden')}
                  aria-label="Hide sidebar"
                  className="p-1 rounded-md text-zinc-400 hover:text-zinc-800 dark:hover:text-zinc-100 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
            )}
          </div>

          {isSidebarCollapsed ? (
            <div className="px-2 py-2 [@media(max-height:640px)]:py-1.5 border-b border-zinc-200/80 dark:border-zinc-800 flex flex-col items-center gap-1.5 shrink-0">
              <button
                type="button"
                onClick={onOpenPalette}
                aria-label="Open Command Palette"
                className="w-10 h-8 inline-flex items-center justify-center rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-900 text-zinc-600 dark:text-zinc-300 hover:text-zinc-950 dark:hover:text-zinc-100 hover:border-zinc-300 dark:hover:border-zinc-700 transition-colors"
              >
                <Search className="w-4 h-4" aria-hidden="true" />
              </button>
              <button
                type="button"
                onClick={onOpenNotifications}
                aria-label="Notifications"
                className="relative w-10 h-8 inline-flex items-center justify-center rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 text-zinc-600 dark:text-zinc-300 hover:bg-zinc-100/70 dark:hover:bg-zinc-800 transition-colors"
              >
                <Bell className="w-4 h-4" aria-hidden="true" />
                {activeNotificationCount > 0 && (
                  <span className="absolute -top-1 -right-1 min-w-[16px] h-[16px] px-1 rounded-full bg-rose-600 text-white text-[10px] font-mono font-semibold tabular-nums flex items-center justify-center">
                    {activeNotificationCount > 9 ? '9+' : activeNotificationCount}
                  </span>
                )}
              </button>
            </div>
          ) : (
            <div className="p-2.5 [@media(max-height:640px)]:py-1.5 border-b border-zinc-200/80 dark:border-zinc-800 space-y-2 [@media(max-height:640px)]:space-y-1.5 shrink-0">
              <button
                type="button"
                onClick={onOpenPalette}
                className="w-full min-h-[34px] inline-flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-900 text-xs text-zinc-500 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100 hover:border-zinc-300 dark:hover:border-zinc-700 transition-colors"
                aria-label="Open Command Palette"
              >
                <span className="inline-flex items-center gap-2 min-w-0">
                  <Search className="w-3.5 h-3.5 text-zinc-400 dark:text-zinc-500 shrink-0" aria-hidden="true" />
                  <span className="truncate">Quick Jump...</span>
                </span>
                <kbd className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-white dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 font-mono text-[10px] text-zinc-500 dark:text-zinc-300 shrink-0">
                  <Command className="w-2.5 h-2.5" aria-hidden="true" />K
                </kbd>
              </button>

              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={onOpenNotifications}
                  aria-label="Notifications"
                  className="flex-1 min-h-[34px] inline-flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 text-xs font-medium text-zinc-700 dark:text-zinc-300 hover:bg-zinc-50 dark:hover:bg-zinc-800/80 transition-colors"
                >
                  <span className="inline-flex items-center gap-1.5 min-w-0">
                    <Bell className="w-3.5 h-3.5 text-zinc-500 dark:text-zinc-400 shrink-0" aria-hidden="true" />
                    <span className="truncate">Alerts</span>
                  </span>
                  {activeNotificationCount > 0 ? (
                    <span className="min-w-[18px] h-[18px] px-1 rounded-full bg-rose-600 text-white text-[10px] font-mono font-semibold tabular-nums flex items-center justify-center shrink-0">
                      {activeNotificationCount > 9 ? '9+' : activeNotificationCount}
                    </span>
                  ) : (
                    <span className="text-[11px] font-mono tabular-nums text-zinc-400 dark:text-zinc-500">0</span>
                  )}
                </button>

                <button
                  type="button"
                  onClick={() => onOpenDoc('README.md')}
                  aria-label="Open documentation"
                  className="min-h-[34px] min-w-[34px] inline-flex items-center justify-center rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 text-zinc-600 dark:text-zinc-300 hover:bg-zinc-50 dark:hover:bg-zinc-800/80 transition-colors shrink-0"
                >
                  <HelpCircle className="w-3.5 h-3.5 text-zinc-500 dark:text-zinc-400" aria-hidden="true" />
                </button>
              </div>

              {onChangeExperienceMode && (
                <div
                  role="group"
                  aria-label="Workspace view mode"
                  className="grid grid-cols-2 gap-1 p-0.5 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-900"
                >
                  <button
                    type="button"
                    onClick={() => onChangeExperienceMode('guided')}
                    className={`px-2 py-1 rounded-md text-[11px] font-medium transition-colors whitespace-nowrap ${
                      experienceMode === 'guided'
                        ? 'bg-white dark:bg-zinc-800 text-zinc-950 dark:text-zinc-50 shadow-xs'
                        : 'text-zinc-500 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-200'
                    }`}
                  >
                    Guided
                  </button>
                  <button
                    type="button"
                    onClick={() => onChangeExperienceMode('developer')}
                    className={`px-2 py-1 rounded-md text-[11px] font-medium transition-colors whitespace-nowrap ${
                      experienceMode === 'developer'
                        ? 'bg-white dark:bg-zinc-800 text-zinc-950 dark:text-zinc-50 shadow-xs'
                        : 'text-zinc-500 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-200'
                    }`}
                  >
                    Developer
                  </button>
                </div>
              )}

              {organizations.length > 1 && (
                <div>
                  <label
                    htmlFor="sidebar-org-switch"
                    className="block text-[10px] font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400 mb-1 px-0.5"
                  >
                    {user.agencyContext?.isDelegatedContext ? 'Home Organization' : 'Active Organization'}
                  </label>
                  <select
                    id="sidebar-org-switch"
                    aria-label="Active Organization"
                    disabled={switchingOrg}
                    value={user.agencyContext?.homeOrganizationId || user.organizationId}
                    onChange={(e) => onSwitchOrg(e.target.value)}
                    className="w-full min-h-[34px] px-2.5 py-1 text-xs rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 text-zinc-800 dark:text-zinc-200 truncate"
                  >
                    {organizations.map((org) => (
                      <option key={org.organizationId} value={org.organizationId}>
                        {org.organizationName} ({org.role})
                      </option>
                    ))}
                  </select>
                </div>
              )}

              {(switchableClients.length > 0 || user.agencyContext?.isDelegatedContext) &&
                onSwitchClientContext &&
                onClearClientContext && (
                  <div>
                    <label
                      htmlFor="sidebar-client-context-switch"
                      className="block text-[10px] font-semibold uppercase tracking-wider text-orange-600 dark:text-orange-400 mb-1 px-0.5"
                    >
                      Client Context
                    </label>
                    <select
                      id="sidebar-client-context-switch"
                      aria-label="Client Context Switcher"
                      disabled={switchingClientContext}
                      value={user.agencyContext?.isDelegatedContext ? user.agencyContext.clientOrganizationId : '__home__'}
                      onChange={(e) => {
                        const val = e.target.value;
                        if (val === '__home__') onClearClientContext();
                        else onSwitchClientContext(val);
                      }}
                      className={`w-full min-h-[34px] px-2.5 py-1 text-xs rounded-lg border truncate ${
                        user.agencyContext?.isDelegatedContext
                          ? 'border-orange-300 dark:border-orange-500/50 bg-orange-50/70 dark:bg-orange-950/30 text-orange-950 dark:text-orange-100 font-medium'
                          : 'border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 text-zinc-800 dark:text-zinc-200'
                      }`}
                    >
                      <option value="__home__">
                        Agency: {user.agencyContext?.homeOrganizationName || user.organizationName}
                      </option>
                      {switchableClients.map((client) => (
                        <option key={client.clientOrganizationId} value={client.clientOrganizationId}>
                          Client: {client.clientOrganizationName} ({client.accessPreset})
                        </option>
                      ))}
                    </select>
                  </div>
                )}
            </div>
          )}

          <SidebarNavItems
            activeTab={activeTab}
            activeDocPath={activeDocPath}
            compactRail={isSidebarCollapsed}
            experienceMode={experienceMode}
            favorites={favorites}
            collapsedSections={collapsedSections}
            getNavItemCount={getNavItemCount}
            onToggleSection={onToggleSection}
            onNavigateTab={onNavigateTab}
            onOpenDoc={onOpenDoc}
            onToggleFavorite={onToggleFavorite}
          />

          <div
            className={`border-t border-zinc-200/80 dark:border-zinc-800 text-xs shrink-0 mt-auto ${
              isSidebarCollapsed
                ? 'px-2 py-2 [@media(max-height:640px)]:py-1.5'
                : 'p-2.5 space-y-2 [@media(max-height:640px)]:py-1.5 [@media(max-height:640px)]:space-y-1.5'
            }`}
          >
            {isSidebarCollapsed ? (
              <div className="flex flex-col items-center gap-1.5 w-full">
                <button
                  type="button"
                  onClick={() => onUpdateSidebarMode('expanded')}
                  aria-label="Expand sidebar"
                  className="w-full h-8 inline-flex items-center justify-center rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-900 text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors"
                >
                  <PanelLeftOpen className="w-4 h-4" />
                </button>

                <div className="grid grid-cols-2 gap-1 w-full">
                  <ThemeSwitcher
                    preference={themePreference}
                    onChange={onChangeTheme}
                    variant="compact"
                    iconOnly
                    showTitle={false}
                    className="!w-full !h-7"
                  />
                  <button
                    type="button"
                    onClick={() => onUpdateSidebarMode('hidden')}
                    aria-label="Hide sidebar"
                    className="w-full h-7 inline-flex items-center justify-center rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 text-zinc-500 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                </div>

                <div className="flex items-center justify-between gap-1 w-full pt-1.5 border-t border-zinc-200/80 dark:border-zinc-800">
                  <button
                    type="button"
                    onClick={() => onNavigateTab('security')}
                    aria-label="Security and account profile"
                    className="w-7 h-7 rounded-full bg-orange-600 text-white font-semibold text-[10px] inline-flex items-center justify-center shrink-0 hover:bg-orange-500 transition-colors"
                  >
                    {userInitials}
                  </button>
                  <button
                    type="button"
                    onClick={onLogout}
                    aria-label="Sign Out"
                    className="w-7 h-7 inline-flex items-center justify-center rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/40 transition-colors shrink-0"
                  >
                    <LogOut className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            ) : (
              <>
                <div className="w-full">
                  <ThemeSwitcher
                    preference={themePreference}
                    onChange={onChangeTheme}
                    variant="segmented"
                    fullWidth
                    showTitle={false}
                  />
                </div>

                <div className="p-2 rounded-xl border border-zinc-200/90 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-900/90 space-y-2">
                  <button
                    type="button"
                    onClick={() => onNavigateTab('security')}
                    className="w-full flex items-center gap-2.5 text-left group"
                  >
                    <div className="w-8 h-8 rounded-full bg-orange-600 text-white font-semibold text-xs flex items-center justify-center shrink-0">
                      {userInitials}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="font-semibold text-zinc-950 dark:text-zinc-50 truncate group-hover:text-orange-600 dark:group-hover:text-orange-400 transition-colors">
                        {user.fullName}
                      </div>
                      <div className="text-[11px] text-zinc-500 dark:text-zinc-400 truncate">
                        {user.organizationName} · {user.role}
                      </div>
                    </div>
                  </button>

                  <div className="flex items-center gap-1.5 pt-1.5 border-t border-zinc-200/80 dark:border-zinc-800">
                    <button
                      type="button"
                      onClick={() => onNavigateTab('security')}
                      className="flex-1 min-h-[30px] inline-flex items-center justify-center gap-1 px-2 py-1 rounded-md border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950 text-[11px] font-medium text-zinc-600 dark:text-zinc-300 hover:border-zinc-300 dark:hover:border-zinc-700 hover:text-zinc-950 dark:hover:text-zinc-100 transition-colors"
                    >
                      <Shield className="w-3 h-3 text-zinc-500 dark:text-zinc-400 shrink-0" aria-hidden="true" />
                      <span>Security</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => onNavigateTab('settings')}
                      className="flex-1 min-h-[30px] inline-flex items-center justify-center gap-1 px-2 py-1 rounded-md border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950 text-[11px] font-medium text-zinc-600 dark:text-zinc-300 hover:border-zinc-300 dark:hover:border-zinc-700 hover:text-zinc-950 dark:hover:text-zinc-100 transition-colors"
                    >
                      <Settings className="w-3 h-3 text-zinc-500 dark:text-zinc-400 shrink-0" aria-hidden="true" />
                      <span>Settings</span>
                    </button>
                    <button
                      type="button"
                      onClick={onLogout}
                      aria-label="Sign Out"
                      className="min-h-[30px] min-w-[30px] inline-flex items-center justify-center rounded-md border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950 text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/40 transition-colors shrink-0"
                    >
                      <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
                    </button>
                  </div>
                </div>
              </>
            )}
          </div>
        </aside>
      )}

      <TabletSidebarRail
        user={user}
        activeTab={activeTab}
        experienceMode={experienceMode}
        activeNotificationCount={activeNotificationCount}
        themePreference={themePreference}
        collapsed={tabletRailCollapsed}
        onExpandMenu={onOpenMobileMenu}
        onCollapseRail={onToggleTabletRail}
        onOpenPalette={onOpenPalette}
        onOpenNotifications={onOpenNotifications}
        onNavigateTab={onNavigateTab}
        onChangeTheme={onChangeTheme}
        onLogout={onLogout}
      />

      <MobileTabletDrawer
        open={mobileMenuOpen}
        user={user}
        organizations={organizations}
        switchableClients={switchableClients}
        switchingOrg={switchingOrg}
        switchingClientContext={switchingClientContext}
        activeTab={activeTab}
        activeDocPath={activeDocPath}
        experienceMode={experienceMode}
        favorites={favorites}
        collapsedSections={collapsedSections}
        activeNotificationCount={activeNotificationCount}
        themePreference={themePreference}
        getNavItemCount={getNavItemCount}
        onClose={onCloseMobileMenu}
        onOpenPalette={onOpenPalette}
        onOpenNotifications={onOpenNotifications}
        onSwitchOrg={onSwitchOrg}
        onSwitchClientContext={onSwitchClientContext}
        onClearClientContext={onClearClientContext}
        onToggleSection={onToggleSection}
        onSetAllSectionsCollapsed={onSetAllSectionsCollapsed}
        onChangeExperienceMode={onChangeExperienceMode}
        onNavigateTab={onNavigateTab}
        onOpenDoc={onOpenDoc}
        onToggleFavorite={onToggleFavorite}
        onChangeTheme={onChangeTheme}
        onLogout={onLogout}
      />
    </>
  );
}

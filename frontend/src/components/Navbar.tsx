import { useRef, useState, useEffect, useCallback } from 'react';
import { 
  Shield, 
  Cpu, 
  Network, 
  Activity, 
  Lock, 
  Zap, 
  Database,
  Search,
  FileCode,
  FileCheck2,
  History,
  Bot,
  ArrowUpRight,
  ChevronLeft,
  ChevronRight,
  LogIn,
  LogOut,
  KeyRound
} from 'lucide-react';

/** Two-letter avatar monogram built from the account email (e.g. analyst@… → AN, obaid.ansari@… → OA). */
const accountInitials = (email?: string | null): string => {
  if (!email) return '?';
  const local = email.split('@')[0] || '';
  const words = local.split(/[._\-+]+/).filter(Boolean);
  if (words.length >= 2) return (words[0][0] + words[1][0]).toUpperCase();
  return (local.slice(0, 2) || '?').toUpperCase();
};

interface NavbarProps {
  currentTab: string;
  onSelectTab: (tab: string) => void;
  mode: 'LIVE' | 'CACHED' | 'OFFLINE';
  onModeChange: (mode: 'LIVE' | 'CACHED' | 'OFFLINE') => void;
  onRefreshData?: () => void;
  onSeedDemo?: () => void;
  onDownloadReport?: () => void;
  onStartTour?: () => void;
  isLoggedIn?: boolean;
  userEmail?: string | null;
  onLogin?: () => void;
}

export const Navbar = ({
  currentTab,
  onSelectTab,
  mode,
  onModeChange,
  onRefreshData,
  onSeedDemo,
  onDownloadReport,
  onStartTour,
  isLoggedIn = false,
  userEmail,
  onLogin,
}: NavbarProps) => {
  const scrollContainerRef = useRef<HTMLDivElement>(null);
  const [canScrollLeft, setCanScrollLeft] = useState(false);
  const [canScrollRight, setCanScrollRight] = useState(false);
  const [userMenuOpen, setUserMenuOpen] = useState(false);
  const userMenuRef = useRef<HTMLDivElement>(null);

  // Close the mobile account popover on outside click / tap / Escape.
  useEffect(() => {
    if (!userMenuOpen) return;
    const closeOnOutside = (event: MouseEvent | TouchEvent) => {
      if (userMenuRef.current && !userMenuRef.current.contains(event.target as Node)) {
        setUserMenuOpen(false);
      }
    };
    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setUserMenuOpen(false);
    };
    document.addEventListener('mousedown', closeOnOutside);
    document.addEventListener('touchstart', closeOnOutside);
    document.addEventListener('keydown', closeOnEscape);
    return () => {
      document.removeEventListener('mousedown', closeOnOutside);
      document.removeEventListener('touchstart', closeOnOutside);
      document.removeEventListener('keydown', closeOnEscape);
    };
  }, [userMenuOpen]);

  // Never leave the popover open when the layout grows back to desktop.
  useEffect(() => {
    const mq = window.matchMedia('(min-width: 640px)');
    const onChange = () => { if (mq.matches) setUserMenuOpen(false); };
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  const navItems = [
    { id: 'landing', label: 'Overview', icon: Shield },
    { id: 'dashboard', label: 'Dashboard', icon: Activity },
    { id: 'inventory', label: 'Inventory', icon: Database },
    { id: 'remediation', label: 'Remediation', icon: Zap },
    { id: 'threat-timeline', label: 'Timeline', icon: Lock },
    { id: 'dependency-graph', label: 'Graph', icon: Network },
    { id: 'pqc-simulator', label: 'Simulator', icon: Cpu },
    { id: 'scanners', label: 'Scanners', icon: Search },
    { id: 'cbom-studio', label: 'CBOM', icon: FileCode },
    { id: 'compliance', label: 'Compliance', icon: FileCheck2 },
    { id: 'history-diff', label: 'Diff', icon: History },
    { id: 'assistant', label: 'Advisor', icon: Bot },
    { id: isLoggedIn ? 'session' : 'login', label: isLoggedIn ? 'Session' : 'Sign In', icon: KeyRound },
  ];

  const checkScroll = useCallback(() => {
    const el = scrollContainerRef.current;
    if (el) {
      setCanScrollLeft(el.scrollLeft > 6);
      setCanScrollRight(el.scrollLeft < el.scrollWidth - el.clientWidth - 6);
    }
  }, []);

  useEffect(() => {
    checkScroll();
    window.addEventListener('resize', checkScroll);
    return () => window.removeEventListener('resize', checkScroll);
  }, [checkScroll]);

  // Center/scroll active tab into view whenever currentTab changes
  useEffect(() => {
    const el = scrollContainerRef.current;
    if (el) {
      const activeEl = el.querySelector<HTMLElement>('[data-active="true"]');
      if (activeEl) {
        activeEl.scrollIntoView({ behavior: 'smooth', block: 'nearest', inline: 'center' });
      }
    }
    checkScroll();
  }, [currentTab, checkScroll]);

  const scroll = (direction: 'left' | 'right') => {
    const el = scrollContainerRef.current;
    if (el) {
      const scrollAmount = 260;
      el.scrollBy({ left: direction === 'left' ? -scrollAmount : scrollAmount, behavior: 'smooth' });
      setTimeout(checkScroll, 300);
    }
  };

  return (
    <header className="sticky top-0 z-50 w-full border-b border-[#e5e5e5] bg-[#faf9f5] shadow-sm select-none">
      {/* Row 1: Top Utility Bar — overflow-visible so the mobile account popover is never clipped */}
      <div className="relative flex h-8 sm:h-9 w-full items-center justify-between gap-2 border-b border-[#e5e5e5] px-3 sm:px-6 text-[10px] sm:text-[11px] uppercase tracking-wider font-mono text-tertiary">
        <div className="flex min-w-0 items-center gap-2 sm:gap-3 shrink-0">
          {isLoggedIn && userEmail ? (
            <>
              {/* Mobile (< sm): initials logo — tap to reveal the full account chip */}
              <div className="relative sm:hidden" ref={userMenuRef}>
                <button
                  type="button"
                  onClick={() => setUserMenuOpen((open) => !open)}
                  aria-label={`Signed in as ${userEmail}`}
                  aria-haspopup="menu"
                  aria-expanded={userMenuOpen}
                  className="relative flex h-6 w-6 items-center justify-center border border-emerald-700 bg-emerald-600 font-mono text-[10px] font-bold normal-case tracking-normal text-white active:bg-emerald-700"
                >
                  {accountInitials(userEmail)}
                  <span className="pointer-events-none absolute -bottom-0.5 -right-0.5 h-1.5 w-1.5 rounded-full border border-[#faf9f5] bg-emerald-400" />
                </button>

                {userMenuOpen && (
                  <div
                    role="menu"
                    className="absolute left-0 top-full z-[60] mt-2 w-60 max-w-[calc(100vw-1.5rem)] border border-[#e5e5e5] bg-white p-2 shadow-lg"
                  >
                    <div className="flex items-center gap-2 border border-emerald-600/30 bg-emerald-500/10 px-2 py-1 text-emerald-900">
                      <span className="relative flex h-2 w-2 shrink-0">
                        <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
                        <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-600"></span>
                      </span>
                      <span className="truncate font-semibold lowercase tracking-normal text-[11px] text-emerald-950">
                        {userEmail}
                      </span>
                      <span className="ml-auto shrink-0 border border-emerald-600/30 bg-white px-1 py-0.2 text-[9px] font-bold text-emerald-700">
                        ONLINE
                      </span>
                    </div>
                    <div className="mt-2 border-t border-[#e5e5e5] pt-2 text-[10px] text-tertiary">
                      <div className="px-1 pb-1 tracking-normal">NTRO SIH26164 · FIPS 203/204/205</div>
                      {onLogin && (
                        <button
                          type="button"
                          role="menuitem"
                          onClick={() => {
                            setUserMenuOpen(false);
                            onLogin();
                          }}
                          className="flex w-full items-center gap-1.5 border border-[#e5e5e5] bg-white px-2 py-1.5 text-[10px] font-mono uppercase tracking-wider text-secondary hover:border-error hover:text-error"
                        >
                          <LogOut className="h-3.5 w-3.5" />
                          Sign out
                        </button>
                      )}
                    </div>
                  </div>
                )}
              </div>

              {/* Desktop (>= sm): full account chip */}
              <div className="hidden sm:flex items-center gap-2 border border-emerald-600/30 bg-emerald-500/10 px-2 py-0.5 text-emerald-900">
                <span className="relative flex h-2 w-2">
                  <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
                  <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-600"></span>
                </span>
                <span className="font-semibold lowercase tracking-normal text-[11px] text-emerald-950">
                  {userEmail}
                </span>
                <span className="border border-emerald-600/30 bg-white px-1 py-0.2 text-[9px] font-bold text-emerald-700">
                  ONLINE
                </span>
              </div>
            </>
          ) : (
            <span className="flex items-center gap-1.5 text-secondary font-semibold">
              <span className="inline-block h-1.5 w-1.5 bg-primary animate-pulse" />
              <span className="hidden sm:inline">NTRO SIH26164</span>
            </span>
          )}
          <span className="hidden sm:inline text-tertiary">/</span>
          <span className="hidden md:inline text-tertiary">
            {isLoggedIn && userEmail ? 'NTRO SIH26164 · FIPS 203/204/205 PQC SUITE' : 'FIPS 203/204/205 PQC SUITE'}
          </span>
        </div>

        <div className="flex items-center gap-1.5 sm:gap-3 shrink-0">
          {/* Mode Switcher */}
          <div className="flex items-center border border-[#e5e5e5] bg-white p-0.5">
            <button
              onClick={() => onModeChange('LIVE')}
              className={`px-1.5 sm:px-2 py-0.5 text-[9px] sm:text-[10px] font-mono transition-colors ${
                mode === 'LIVE'
                  ? 'bg-secondary text-white font-bold'
                  : 'text-tertiary hover:text-secondary'
              }`}
            >
              LIVE
            </button>
            <button
              onClick={() => onModeChange('CACHED')}
              className={`px-1.5 sm:px-2 py-0.5 text-[9px] sm:text-[10px] font-mono transition-colors ${
                mode === 'CACHED'
                  ? 'bg-amber-600 text-white font-bold'
                  : 'text-tertiary hover:text-secondary'
              }`}
            >
              CACHED
            </button>
            <button
              onClick={() => onModeChange('OFFLINE')}
              className={`px-1.5 sm:px-2 py-0.5 text-[9px] sm:text-[10px] font-mono transition-colors ${
                mode === 'OFFLINE'
                  ? 'bg-blue-600 text-white font-bold'
                  : 'text-tertiary hover:text-secondary'
              }`}
            >
              OFFLINE
            </button>
          </div>

          {/* Quick Actions */}
          {onStartTour && (
            <button
              onClick={onStartTour}
              title="Launch Guided Tour Onboarding"
              className="hidden sm:inline-flex items-center whitespace-nowrap px-1.5 sm:px-2 py-0.5 text-[9px] sm:text-[10px] font-mono border border-primary bg-primary text-white font-bold hover:bg-primary-deep transition-colors"
            >
              ★ TOUR
            </button>
          )}

          {onRefreshData && (
            <button
              onClick={onRefreshData}
              title="Recalculate MWQRS Scores"
              className="hidden lg:inline-flex items-center px-2 py-0.5 text-[10px] font-mono border border-[#e5e5e5] bg-white text-secondary hover:border-primary hover:text-primary transition-colors"
            >
              RECALCULATE
            </button>
          )}

          {onSeedDemo && (
            <button
              onClick={onSeedDemo}
              title="Seed Default Demo Services"
              className="hidden xl:inline-flex items-center whitespace-nowrap px-2 py-0.5 text-[10px] font-mono border border-[#e5e5e5] bg-white text-secondary hover:border-primary hover:text-primary transition-colors"
            >
              RE-SEED
            </button>
          )}

          {onDownloadReport && (
            <button
              onClick={onDownloadReport}
              title="Download Full Report"
              className="hidden sm:inline-flex items-center px-2 py-0.5 text-[10px] font-mono border border-[#e5e5e5] bg-white text-secondary hover:border-secondary transition-colors"
            >
              REPORT .MD
            </button>
          )}

          {/* Auth action: login/logout (on mobile the sign-out lives in the avatar menu) */}
          {onLogin && (
            <button
              onClick={onLogin}
              title={isLoggedIn ? 'Sign out' : 'Sign in / open login'}
              className={`${isLoggedIn ? 'hidden sm:inline-flex' : 'inline-flex'} items-center gap-1.5 px-2 sm:px-3 py-1.5 text-[10px] sm:text-xs font-mono border whitespace-nowrap shrink-0 transition-all duration-150 ${
                isLoggedIn
                  ? 'border-[#e5e5e5] bg-white text-secondary hover:border-error hover:text-error'
                  : 'border-primary bg-primary text-white font-bold hover:bg-primary-deep'
              }`}
            >
              <LogIn className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">{isLoggedIn ? 'Sign out' : 'Log in'}</span>
            </button>
          )}
        </div>
      </div>

      {/* Row 2: Brand & Primary Action */}
      <div className="flex h-14 sm:h-16 items-center justify-between px-3 sm:px-6 gap-3">
        {/* Brand / Logo */}
        <div 
          onClick={() => onSelectTab('landing')}
          className="flex cursor-pointer items-center gap-2.5 sm:gap-3 shrink-0 group"
        >
          <div className="flex h-8 w-8 sm:h-9 sm:w-9 items-center justify-center bg-secondary text-white font-bold text-sm border border-secondary shadow-flat-sm group-hover:bg-primary group-hover:border-primary transition-colors">
            E
          </div>
          <div>
            <div className="font-display text-base sm:text-lg font-extrabold tracking-tight text-secondary leading-none">
              ECDAT<span className="text-primary font-normal">.suite</span>
            </div>
            <div className="text-[9px] sm:text-[10px] font-mono uppercase tracking-widest text-tertiary mt-1">
              Cryptographic Discovery
            </div>
          </div>
        </div>

        {/* Right Controls: Console Button (logged-in users only) */}
        {isLoggedIn ? (
          <button
            onClick={() => onSelectTab('dashboard')}
            className="flex items-center gap-1.5 bg-primary px-3 sm:px-4 py-1.5 sm:py-2 text-[11px] sm:text-xs font-bold uppercase tracking-wider text-white hover:bg-primary-deep transition-all shadow-flat-sm hover:-translate-y-0.5"
          >
            <span>Console</span>
            <ArrowUpRight className="h-3.5 w-3.5 sm:h-4 sm:w-4" />
          </button>
        ) : null}
      </div>

      {/* Row 3: Dedicated Full-Width Persistent Navigation Bar (NEVER HIDDEN, ALWAYS VISIBLE ACROSS ALL SCREEN SIZES) */}
      <div className="relative w-full border-t border-[#e5e5e5] bg-white">
        {/* Left scroll chevron button (visible when scrollable to the left) */}
        {canScrollLeft && (
          <button
            onClick={() => scroll('left')}
            aria-label="Scroll navigation left"
            className="absolute left-0 top-0 bottom-0 z-20 flex w-7 items-center justify-center bg-white/95 border-r border-[#e5e5e5] text-secondary hover:text-primary hover:bg-[#faf9f5] transition-colors shadow-sm"
          >
            <ChevronLeft className="h-4 w-4" />
          </button>
        )}

        {/* Navigation Scroll Container — Centered Dock in the Middle */}
        <div
          ref={scrollContainerRef}
          onScroll={checkScroll}
          className="w-full overflow-x-auto scroll-smooth no-scrollbar flex justify-start md:justify-center"
        >
          <nav
            aria-label="Cryptographic Discovery Modules"
            className="flex w-max min-w-full items-center justify-start lg:justify-center gap-1 sm:gap-1.5 px-3 sm:px-6 py-1.5"
          >
            {navItems.map((item) => {
              const Icon = item.icon;
              const isActive = currentTab === item.id;

              return (
                <button
                  key={item.id}
                  data-active={isActive}
                  onClick={() => onSelectTab(item.id)}
                  className={`group relative flex items-center gap-1.5 px-2.5 sm:px-3 py-1.5 text-[11px] sm:text-xs font-medium uppercase tracking-wider font-mono border whitespace-nowrap shrink-0 transition-all duration-150 hover:-translate-y-0.5 ${
                    isActive
                      ? 'border-secondary bg-secondary text-white font-bold shadow-flat-sm'
                      : 'border-transparent text-secondary hover:border-primary hover:bg-[#faf9f5] hover:text-primary'
                  }`}
                >
                  <Icon className={`h-3.5 w-3.5 shrink-0 transition-colors ${isActive ? 'text-primary' : 'text-primary'}`} />
                  <span>{item.label}</span>
                  {isActive && (
                    <span className="absolute -bottom-1 left-1/2 -translate-x-1/2 w-1.5 h-1.5 bg-primary" />
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        {/* Right scroll chevron button (visible when scrollable to the right) */}
        {canScrollRight && (
          <button
            onClick={() => scroll('right')}
            aria-label="Scroll navigation right"
            className="absolute right-0 top-0 bottom-0 z-20 flex w-7 items-center justify-center bg-white/95 border-l border-[#e5e5e5] text-secondary hover:text-primary hover:bg-[#faf9f5] transition-colors shadow-sm"
          >
            <ChevronRight className="h-4 w-4" />
          </button>
        )}
      </div>
    </header>
  );
};

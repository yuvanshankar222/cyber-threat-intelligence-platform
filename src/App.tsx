import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  FileDown,
  Globe,
  History,
  KeyRound,
  LogOut,
  Menu,
  RefreshCw,
  ShieldCheck,
  SlidersHorizontal,
  Users,
  X,
} from 'lucide-react';
import { api, ApiError, setCsrfToken } from './api';
import { AuthScreen } from './components/AuthScreen';
import { DashboardView } from './components/DashboardView';
import { IndicatorDetailView } from './components/IndicatorDetailView';
import { LiveThreatMapView } from './components/LiveThreatMapView';
import { ModelEvaluationView } from './components/ModelEvaluationView';
import { SecuritySettingsModal } from './components/SecuritySettingsModal';
import { ThreatHistoryView } from './components/ThreatHistoryView';
import { UsersAndAuditView } from './components/UsersAndAuditView';
import type { UserPublic } from './types';

type Page = 'dashboard' | 'map' | 'history' | 'detail' | 'model' | 'users';

export default function App() {
  const [booting, setBooting] = useState(true);
  const [user, setUser] = useState<UserPublic | null>(null);
  const [setupRequired, setSetupRequired] = useState(false);
  const [storageMode, setStorageMode] = useState<'mongodb' | 'in-memory-preview'>('in-memory-preview');
  const [requiresTotpPending, setRequiresTotpPending] = useState(false);
  const [pendingEmail, setPendingEmail] = useState('');

  const [activePage, setActivePage] = useState<Page>('dashboard');
  const [previousPage, setPreviousPage] = useState<Page>('dashboard');
  const [selectedIndicatorId, setSelectedIndicatorId] = useState<string | null>(null);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [securityModalOpen, setSecurityModalOpen] = useState(false);

  const [collecting, setCollecting] = useState(false);
  const [exportingPdf, setExportingPdf] = useState(false);
  const [banner, setBanner] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const [refreshSignal, setRefreshSignal] = useState(0);

  const checkSession = useCallback(async () => {
    try {
      const status = await api.authStatus();
      setSetupRequired(status.setupRequired);
      setStorageMode(status.storageMode);

      if (status.setupRequired) {
        setUser(null);
        return;
      }

      try {
        const me = await api.me();
        setCsrfToken(me.csrfToken);
        if (me.requiresTotp) {
          setRequiresTotpPending(true);
          setPendingEmail(me.user.email);
          setUser(null);
        } else {
          setUser(me.user);
          setRequiresTotpPending(false);
        }
      } catch {
        setUser(null);
      }
    } catch {
      // keep defaults
    } finally {
      setBooting(false);
    }
  }, []);

  useEffect(() => {
    void checkSession();
  }, [checkSession]);

  const handleOpenIndicator = useCallback(
    (id: string) => {
      if (activePage !== 'detail') setPreviousPage(activePage);
      setSelectedIndicatorId(id);
      setActivePage('detail');
    },
    [activePage],
  );

  const handleCollect = async () => {
    setCollecting(true);
    setBanner(null);
    try {
      const res = await api.collectFeeds();
      setRefreshSignal((s) => s + 1);
      setBanner({
        type: 'ok',
        text: `Feed sync complete: ${res.newIndicators} new, ${res.updatedIndicators} updated, ${res.duplicates} duplicates skipped, ${res.invalid} invalid rejected, ${res.newAlerts} new High alerts (${res.durationMs}ms).`,
      });
    } catch (err) {
      setBanner({
        type: 'err',
        text: err instanceof ApiError ? err.message : 'Feed collection failed.',
      });
    } finally {
      setCollecting(false);
    }
  };

  const handleExportPdf = async () => {
    setExportingPdf(true);
    setBanner(null);
    try {
      await api.downloadPdfReport();
      setBanner({ type: 'ok', text: 'PDF threat intelligence report downloaded.' });
    } catch (err) {
      setBanner({
        type: 'err',
        text: err instanceof ApiError ? err.message : 'PDF export failed.',
      });
    } finally {
      setExportingPdf(false);
    }
  };

  const handleLogout = async () => {
    await api.logout().catch(() => {});
    setCsrfToken('');
    setUser(null);
    setRequiresTotpPending(false);
    setActivePage('dashboard');
    setSelectedIndicatorId(null);
  };

  if (booting) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#F6F8FA]">
        <p className="text-sm text-slate-600">Loading Sentinel Grid...</p>
      </div>
    );
  }

  if (!user) {
    return (
      <AuthScreen
        setupRequired={setupRequired}
        requiresTotpPending={requiresTotpPending}
        storageMode={storageMode}
        pendingEmail={pendingEmail}
        onAuthenticated={(u) => {
          setUser(u);
          setSetupRequired(false);
          setRequiresTotpPending(false);
        }}
        onTotpRequired={(email) => {
          setPendingEmail(email);
          setRequiresTotpPending(true);
        }}
        onCancelTotp={() => void handleLogout()}
      />
    );
  }

  const canModify = user.role === 'admin' || user.role === 'analyst';

  const navItems: Array<{ id: Page; label: string; icon: typeof Activity; show: boolean }> = [
    { id: 'dashboard', label: 'Dashboard', icon: Activity, show: true },
    { id: 'map', label: 'Live Map', icon: Globe, show: true },
    { id: 'history', label: 'Threat History', icon: History, show: true },
    { id: 'model', label: 'Model Evaluation', icon: SlidersHorizontal, show: true },
    { id: 'users', label: 'Users & Audit', icon: Users, show: user.role === 'admin' },
  ];

  const pageTitle =
    activePage === 'dashboard'
      ? 'Threat Dashboard'
      : activePage === 'map'
      ? 'Live Threat Map'
      : activePage === 'history'
      ? 'Threat History'
      : activePage === 'detail'
      ? 'Indicator Details'
      : activePage === 'model'
      ? 'Model Evaluation'
      : 'Users & Audit Log';

  const navigate = (page: Page) => {
    setActivePage(page);
    setMobileMenuOpen(false);
  };

  const sidebarContent = (
    <div className="h-full flex flex-col bg-[#0F172A] text-slate-200">
      <div className="px-6 h-16 flex items-center justify-between border-b border-slate-800">
        <div className="flex items-center gap-2.5">
          <ShieldCheck className="w-5 h-5 text-sky-400" aria-hidden="true" />
          <span
            className="text-base font-semibold tracking-tight text-white whitespace-nowrap"
            style={{ fontFamily: 'var(--font-display)' }}
          >
            Sentinel Grid
          </span>
        </div>
        <button
          type="button"
          onClick={() => setMobileMenuOpen(false)}
          aria-label="Close navigation"
          className="lg:hidden p-1 text-slate-400 hover:text-white cursor-pointer"
        >
          <X className="w-5 h-5" aria-hidden="true" />
        </button>
      </div>

      <nav className="flex-1 px-3 py-5 space-y-1" aria-label="Main navigation">
        {navItems
          .filter((item) => item.show)
          .map((item) => {
            const Icon = item.icon;
            const active =
              activePage === item.id || (activePage === 'detail' && previousPage === item.id);
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => navigate(item.id)}
                className={`w-full flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-sm font-medium transition-colors cursor-pointer whitespace-nowrap ${
                  active ? 'bg-slate-800 text-white' : 'text-slate-300 hover:bg-slate-800/60 hover:text-white'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>{item.label}</span>
              </button>
            );
          })}
      </nav>

      <div className="p-4 border-t border-slate-800 space-y-3">
        <div className="px-2">
          <p className="text-sm font-medium text-white truncate">{user.name}</p>
          <p className="text-xs text-slate-400 truncate">
            {user.email} · <span className="capitalize">{user.role}</span>
          </p>
        </div>
        <div className="flex flex-col gap-1">
          <button
            type="button"
            onClick={() => {
              setSecurityModalOpen(true);
              setMobileMenuOpen(false);
            }}
            className="w-full flex items-center gap-2.5 px-3 py-2 text-xs text-slate-300 hover:text-white hover:bg-slate-800 rounded-lg cursor-pointer"
          >
            <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
            <span>2FA Security ({user.totpEnabled ? 'On' : 'Off'})</span>
          </button>
          <button
            type="button"
            onClick={() => void handleLogout()}
            className="w-full flex items-center gap-2.5 px-3 py-2 text-xs text-slate-300 hover:text-white hover:bg-slate-800 rounded-lg cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Sign out</span>
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex bg-[#F6F8FA]">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-64 shrink-0 sticky top-0 h-screen">{sidebarContent}</aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div className="w-64 h-full">{sidebarContent}</div>
          <button
            type="button"
            aria-label="Close overlay"
            className="flex-1 bg-slate-900/50 cursor-pointer"
            onClick={() => setMobileMenuOpen(false)}
          />
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-16 bg-white border-b border-slate-200 px-4 sm:px-6 lg:px-8 flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-1.5 text-slate-600 hover:text-slate-900 cursor-pointer"
            >
              <Menu className="w-5 h-5" aria-hidden="true" />
            </button>
            <h1 className="text-lg font-semibold text-slate-900 truncate">{pageTitle}</h1>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              disabled={exportingPdf}
              onClick={() => void handleExportPdf()}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 disabled:opacity-60 cursor-pointer whitespace-nowrap shrink-0"
            >
              <FileDown className="w-3.5 h-3.5" aria-hidden="true" />
              <span className="hidden sm:inline">{exportingPdf ? 'Generating...' : 'Export PDF'}</span>
            </button>

            {canModify && (
              <button
                type="button"
                disabled={collecting}
                onClick={() => void handleCollect()}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-[#0F4C81] hover:bg-[#0D3E69] disabled:opacity-60 rounded-lg cursor-pointer whitespace-nowrap shrink-0"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${collecting ? 'animate-spin' : ''}`} aria-hidden="true" />
                <span className="sm:hidden">{collecting ? 'Sync...' : 'Collect'}</span>
                <span className="hidden sm:inline">{collecting ? 'Collecting...' : 'Collect feeds'}</span>
              </button>
            )}
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1440px] w-full mx-auto space-y-5">
          {banner && (
            <div
              role={banner.type === 'err' ? 'alert' : 'status'}
              className={`px-4 py-2.5 rounded-lg border text-xs flex items-center justify-between gap-4 ${
                banner.type === 'ok'
                  ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
                  : 'bg-red-50 border-red-200 text-red-800'
              }`}
            >
              <span>{banner.text}</span>
              <button
                type="button"
                aria-label="Dismiss message"
                onClick={() => setBanner(null)}
                className="p-0.5 cursor-pointer"
              >
                <X className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            </div>
          )}

          {activePage === 'dashboard' && (
            <DashboardView
              role={user.role}
              refreshSignal={refreshSignal}
              onSelectIndicator={handleOpenIndicator}
              onOpenHistory={() => navigate('history')}
              onOpenLiveMap={() => navigate('map')}
            />
          )}

          {activePage === 'map' && (
            <LiveThreatMapView refreshSignal={refreshSignal} onSelectIndicator={handleOpenIndicator} />
          )}

          {activePage === 'history' && (
            <ThreatHistoryView refreshSignal={refreshSignal} onSelectIndicator={handleOpenIndicator} />
          )}

          {activePage === 'detail' && selectedIndicatorId && (
            <IndicatorDetailView
              indicatorId={selectedIndicatorId}
              role={user.role}
              onBack={() => setActivePage(previousPage)}
            />
          )}

          {activePage === 'model' && <ModelEvaluationView role={user.role} />}

          {activePage === 'users' && user.role === 'admin' && (
            <UsersAndAuditView currentUserId={user.id} />
          )}
        </main>
      </div>

      {securityModalOpen && (
        <SecuritySettingsModal
          user={user}
          onClose={() => setSecurityModalOpen(false)}
          onUserUpdated={(updated) => setUser(updated)}
        />
      )}
    </div>
  );
}

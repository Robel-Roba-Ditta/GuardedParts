import '@fontsource-variable/geist';
import './index.css';
import {
  BellRing,
  ChartColumn,
  ClipboardList,
  DatabaseBackup,
  LayoutDashboard,
  LifeBuoy,
  LogOut,
  Menu,
  Moon,
  Package,
  ScrollText,
  Sun,
  UserCog,
  Users as UsersIcon,
  X,
} from 'lucide-react';
import { StrictMode, useCallback, useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter, Link, NavLink, Navigate, Route, Routes, useLocation, useNavigate } from 'react-router-dom';
import { api, lastRequestAt, setHooks } from './api';
import { Mark } from './logo';
import { rules } from './rules';
import { Caught, Code, Enroll, Forgot, Lost, MfaReset, Register, Reset, SignIn, Verify } from './pages/auth';
import { Account, Alerts, Backups, Guidance, Logs, Roles, Users } from './pages/security';
import { BinCard, Parts, Reports, Requests, Today } from './pages/stock';
import { Avatar, Dialog, Form, roleName } from './ui';

export interface User {
  id: number;
  username: string;
  fullName: string;
  email: string;
  role: string;
  permissions: string[];
}

const IDLE_MINUTES = 15;

// The chosen theme is a display preference only; nothing about the session is stored in the browser.
const initialTheme = () => localStorage.getItem('theme') ?? (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
document.documentElement.dataset.theme = initialTheme();

function ThemeToggle() {
  const [theme, setTheme] = useState(() => document.documentElement.dataset.theme);
  useEffect(() => {
    const system = matchMedia('(prefers-color-scheme: dark)');
    const follow = () => {
      if (localStorage.getItem('theme')) return;
      document.documentElement.dataset.theme = system.matches ? 'dark' : 'light';
      setTheme(document.documentElement.dataset.theme);
    };
    system.addEventListener('change', follow);
    return () => system.removeEventListener('change', follow);
  }, []);
  const next = theme === 'dark' ? 'light' : 'dark';
  return (
    <button
      type="button"
      aria-label={`Switch to ${next} theme`}
      title={`Switch to ${next} theme`}
      className="grid size-9 shrink-0 place-items-center rounded-lg text-[#b9c2e6] hover:bg-white/10 hover:text-white"
      onClick={() => {
        localStorage.setItem('theme', next);
        document.documentElement.dataset.theme = next;
        setTheme(next);
      }}
    >
      {theme === 'dark' ? <Sun aria-hidden="true" className="size-4" /> : <Moon aria-hidden="true" className="size-4" />}
    </button>
  );
}

/** Warns two minutes before the idle limit and keeps the server session alive while someone is working. */
function IdleWatch({ onExpire }: { onExpire: () => void }) {
  const [warning, setWarning] = useState(false);
  const active = useRef(0);
  useEffect(() => {
    active.current = Date.now();
    const touch = () => (active.current = Date.now());
    const events = ['keydown', 'pointerdown', 'scroll'] as const;
    events.forEach((e) => window.addEventListener(e, touch, { passive: true }));
    const timer = setInterval(() => {
      const idle = (Date.now() - active.current) / 60_000;
      if (idle >= IDLE_MINUTES) onExpire();
      else setWarning(idle >= IDLE_MINUTES - 2);
      if (idle < 1 && Date.now() - lastRequestAt > 4 * 60_000) void api.get('account').catch(() => {});
    }, 15_000);
    return () => {
      clearInterval(timer);
      events.forEach((e) => window.removeEventListener(e, touch));
    };
  }, [onExpire]);
  return (
    <Dialog title="Still there?" open={warning} onClose={() => setWarning(false)}>
      <p className="mb-4 text-mute">You will be signed out in about two minutes.</p>
      <button
        className="btn"
        onClick={() => {
          active.current = Date.now();
          setWarning(false);
          void api.get('account');
        }}
      >
        Stay signed in
      </button>
    </Dialog>
  );
}

function Shell({ user, signOut, reload }: { user: User; signOut: () => void; reload: () => Promise<void> }) {
  const has = (p: string) => user.permissions.includes(p);
  const location = useLocation();
  const main = useRef<HTMLElement>(null);
  const [openPath, setOpenPath] = useState<string | null>(null);
  const menu = openPath === location.pathname;
  useEffect(() => {
    main.current?.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }, [location.pathname]);
  const links = [
    ['/', 'Today', LayoutDashboard, true],
    ['/parts', 'Parts', Package, has('parts.read')],
    ['/requests', 'Requests', ClipboardList, has('parts.read')],
    ['/reports', 'Reports', ChartColumn, has('reports.read')],
    ['/users', 'Users', UsersIcon, has('users.read')],
    ['/roles', 'Role changes', UserCog, true],
    ['/logs', 'Audit log', ScrollText, has('logs.read')],
    ['/alerts', 'Alerts', BellRing, has('alerts.manage')],
    ['/backups', 'Backups', DatabaseBackup, has('backups.manage')],
    ['/guidance', 'Guidance', LifeBuoy, true],
  ] as const;
  return (
    <div className="lg:pl-64">
      <a href="#main" className="sr-only z-50 rounded-lg bg-surface px-3 py-2 focus:not-sr-only focus:fixed focus:top-3 focus:left-3">
        Skip to content
      </a>
      <div className="sticky top-0 z-30 flex items-center gap-3 bg-navy px-4 py-3 text-white lg:hidden">
        <Mark className="size-8" />
        <span className="font-semibold">GuardedParts</span>
        <button
          type="button"
          aria-expanded={menu}
          aria-controls="sidebar"
          aria-label={menu ? 'Close menu' : 'Open menu'}
          className="ml-auto grid size-9 place-items-center rounded-lg hover:bg-white/10"
          onClick={() => setOpenPath(menu ? null : location.pathname)}
        >
          {menu ? <X aria-hidden="true" className="size-5" /> : <Menu aria-hidden="true" className="size-5" />}
        </button>
      </div>
      {menu && (
        <button
          type="button"
          aria-label="Close menu overlay"
          tabIndex={-1}
          className="fixed inset-0 top-14 z-30 bg-navy/60 lg:hidden"
          onClick={() => setOpenPath(null)}
        />
      )}
      <aside
        id="sidebar"
        className={`fixed bottom-0 left-0 z-40 w-64 flex-col bg-navy px-3 pb-3 text-white lg:top-0 lg:flex ${menu ? 'top-14 flex' : 'hidden'}`}
      >
        <div className="hidden items-center gap-3 px-2 py-5 lg:flex">
          <Mark />
          <span className="text-[1.05rem] font-semibold tracking-tight">GuardedParts</span>
        </div>
        <nav aria-label="Main" className="flex-1 space-y-0.5 overflow-y-auto pt-3 lg:pt-0">
          {links
            .filter((l) => l[3])
            .map(([to, label, Icon]) => (
              <NavLink
                key={to}
                to={to}
                end={to === '/'}
                onClick={() => setOpenPath(null)}
                className={({ isActive }) =>
                  `flex items-center gap-3 rounded-control px-3 py-2.5 font-medium no-underline transition-colors ${isActive ? 'bg-white/12 text-white [&>svg]:text-amber' : 'text-[#b9c2e6] hover:bg-white/6 hover:text-white'}`
                }
              >
                <Icon aria-hidden="true" className="size-[18px]" />
                {label}
              </NavLink>
            ))}
        </nav>
        <div className="mt-3 rounded-2xl bg-white/7 p-2">
          <Link to="/account" className="flex items-center gap-3 rounded-xl p-1.5 text-white no-underline hover:bg-white/10">
            <Avatar name={user.fullName} />
            <span className="min-w-0 leading-tight">
              <span className="block truncate text-[13px] font-semibold">{user.fullName}</span>
              <span className="block truncate text-xs text-[#b9c2e6]">{roleName[user.role]}</span>
            </span>
          </Link>
          <div className="mt-1 flex items-center justify-between border-t border-white/10 pt-1">
            <button
              type="button"
              onClick={signOut}
              className="flex items-center gap-2 rounded-lg px-2.5 py-2 text-[13px] font-medium text-[#b9c2e6] hover:bg-white/10 hover:text-white"
            >
              <LogOut aria-hidden="true" className="size-4" />
              Sign out
            </button>
            <ThemeToggle />
          </div>
        </div>
      </aside>
      <main id="main" ref={main} tabIndex={-1} className="mx-auto max-w-[1180px] px-4 pt-6 pb-16 !outline-none sm:px-8 sm:pt-8">
        <Routes>
          <Route path="/" element={<Today user={user} />} />
          {has('parts.read') && <Route path="/parts" element={<Parts user={user} />} />}
          {has('parts.read') && <Route path="/parts/:id" element={<BinCard key={location.pathname} user={user} />} />}
          {has('parts.read') && <Route path="/requests" element={<Requests user={user} />} />}
          {has('reports.read') && <Route path="/reports" element={<Reports />} />}
          {has('users.read') && <Route path="/users" element={<Users user={user} />} />}
          <Route path="/roles" element={<Roles user={user} />} />
          {has('logs.read') && <Route path="/logs" element={<Logs />} />}
          {has('alerts.manage') && <Route path="/alerts" element={<Alerts />} />}
          {has('backups.manage') && <Route path="/backups" element={<Backups />} />}
          <Route path="/guidance" element={<Guidance />} />
          <Route path="/account" element={<Account reloadUser={reload} />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </main>
    </div>
  );
}

/** Pages reached from an email link or before signing in. */
const OPEN = ['/register', '/forgot', '/lost', '/reset', '/verify', '/mfa-reset', '/caught'];

function App() {
  const [user, setUser] = useState<User | null | undefined>(() => (OPEN.includes(window.location.pathname) ? null : undefined));
  const [notice, setNotice] = useState('');
  const [stepUp, setStepUp] = useState<(ok: boolean) => void>();
  const go = useNavigate();
  const { pathname } = useLocation();

  const load = useCallback(async () => {
    try {
      setUser((await api.get('account')).user);
    } catch {
      setUser(null);
    }
  }, []);

  useEffect(() => {
    setHooks({
      stepUp: () => new Promise<boolean>((resolve) => setStepUp(() => resolve)),
      signedOut: (message) => {
        setUser(null);
        if (message) setNotice(message);
      },
    });
    if (OPEN.includes(window.location.pathname)) return;
    let active = true;
    void api.get('account').then(
      (res) => {
        if (active) setUser(res.user);
      },
      () => {
        if (active) setUser(null);
      },
    );
    return () => {
      active = false;
    };
  }, []);

  const enter = async () => {
    await load();
    setNotice('');
    go('/');
  };
  const signOut = useCallback(async () => {
    await api.post('auth/logout').catch(() => {});
    setUser(null);
    go('/');
  }, [go]);
  const expire = useCallback(() => {
    setNotice('You were signed out after 15 minutes without activity.');
    void signOut();
  }, [signOut]);
  const finishStepUp = (ok: boolean) => {
    stepUp?.(ok);
    setStepUp(undefined);
  };

  if (user === undefined)
    return (
      <p className="grid min-h-dvh place-items-center text-mute" role="status">
        Loading…
      </p>
    );
  return (
    <>
      {user && !OPEN.includes(pathname) ? (
        <>
          <Shell user={user} signOut={() => void signOut()} reload={load} />
          <IdleWatch onExpire={expire} />
        </>
      ) : (
        <Routes>
          <Route path="/code" element={<Code onDone={enter} />} />
          <Route path="/enroll" element={<Enroll onDone={enter} />} />
          <Route path="/register" element={<Register />} />
          <Route path="/forgot" element={<Forgot />} />
          <Route path="/lost" element={<Lost />} />
          <Route path="/reset" element={<Reset />} />
          <Route path="/verify" element={<Verify />} />
          <Route path="/mfa-reset" element={<MfaReset />} />
          <Route path="/caught" element={<Caught />} />
          <Route path="*" element={<SignIn notice={notice} />} />
        </Routes>
      )}
      <Dialog title="Confirm it is you" open={!!stepUp} onClose={() => finishStepUp(false)}>
        <p className="mb-4 text-mute">
          This action needs a fresh code from your authenticator app. Wait for a new code if you just used one.
        </p>
        <Form
          fields={[{ name: 'code', label: '6-digit code', autoComplete: 'one-time-code', code: true, ...rules.otp }]}
          submit="Confirm"
          wide
          onSubmit={async (v) => {
            await api.post('auth/step-up', v);
            finishStepUp(true);
          }}
        />
      </Dialog>
    </>
  );
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <BrowserRouter>
      <App />
    </BrowserRouter>
  </StrictMode>,
);

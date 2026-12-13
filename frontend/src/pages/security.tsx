import { startRegistration } from '@simplewebauthn/browser';
import {
  BellRing,
  Check,
  DatabaseBackup,
  Fingerprint,
  History,
  KeyRound,
  Laptop,
  LifeBuoy,
  LockKeyhole,
  MailWarning,
  RefreshCw,
  RotateCcw,
  ScrollText,
  ShieldAlert,
  ShieldCheck,
  Siren,
  Smartphone,
  UserCog,
  X,
} from 'lucide-react';
import { ReactNode, useState } from 'react';
import { api } from '../api';
import {
  Avatar,
  Badge,
  Card,
  Dialog,
  Empty,
  Form,
  Page,
  PasswordField,
  SearchBox,
  Stat,
  Stats,
  Status,
  Table,
  Tabs,
  Tone,
  roleName,
  useAction,
  useData,
  when,
} from '../ui';
import { personalWords, rules } from '../rules';
import { Columns, lastDays } from '../viz';
import type { User } from '../main';

const roleOptions = Object.entries(roleName);
const can = (u: User, p: string) => u.permissions.includes(p);
const title = (s: string) => s.charAt(0).toUpperCase() + s.slice(1).toLowerCase();

function Act({ label, run, alt, icon }: { label: string; run: () => Promise<unknown>; alt?: boolean; icon?: ReactNode }) {
  const a = useAction();
  return (
    <div>
      <button className={`${alt ? 'btn-alt' : 'btn'} btn-sm`} disabled={a.busy} onClick={() => a.run(run)}>
        {icon && (
          <span aria-hidden="true" className="*:size-3.5">
            {icon}
          </span>
        )}
        {label}
      </button>
      <Status error={a.error} />
    </div>
  );
}

export function Roles({ user }: { user: User }) {
  const { data, error, reload } = useData<any[]>('role-requests');
  const [asking, setAsking] = useState(false);
  const status: Record<string, Tone> = { PENDING: 'warn', APPROVED: 'good', DECLINED: 'bad' };
  return (
    <Page
      title="Role changes"
      intro="Nobody can approve their own request. Privileged roles need the Security Auditor."
      actions={
        <button className="btn" onClick={() => setAsking(true)}>
          <UserCog aria-hidden="true" className="size-4" />
          Request a role
        </button>
      }
    >
      <Status error={error} />
      <div className="card mb-5 flex flex-wrap items-center gap-4 p-5">
        <Avatar name={user.fullName} size="lg" />
        <div>
          <p className="text-[13px] text-mute">Your role</p>
          <p className="text-lg font-semibold">{roleName[user.role]}</p>
        </div>
      </div>
      <Card flush>
        <Table
          label="Role change requests"
          empty="No role change requests."
          head={['For', 'Change', 'Reason', 'Requested by', 'Status', 'Decided by', '']}
          rows={(data ?? []).map((r) => (
            <tr key={r.id}>
              <td>
                <span className="flex items-center gap-2 whitespace-nowrap">
                  <Avatar name={r.user ?? '?'} size="sm" />
                  {r.user}
                </span>
              </td>
              <td className="min-w-48">
                <span className="text-mute">{roleName[r.fromRole]} to </span>
                <b>{roleName[r.toRole]}</b>
              </td>
              <td className="min-w-48 text-mute">{r.reason}</td>
              <td className="whitespace-nowrap">{r.requester}</td>
              <td>
                <Badge tone={status[r.status]}>{title(r.status)}</Badge>
              </td>
              <td className="whitespace-nowrap text-mute">{r.decider ?? ''}</td>
              <td>
                {r.canDecide && (
                  <span className="flex justify-end gap-2">
                    <Act
                      label="Approve"
                      icon={<Check />}
                      run={async () => {
                        await api.post(`role-requests/${r.id}/decision`, { approve: true });
                        await reload();
                      }}
                    />
                    <Act
                      alt
                      label="Decline"
                      icon={<X />}
                      run={async () => {
                        await api.post(`role-requests/${r.id}/decision`, { approve: false });
                        await reload();
                      }}
                    />
                  </span>
                )}
              </td>
            </tr>
          ))}
        />
      </Card>
      <Dialog
        title="Request a role"
        open={asking}
        onClose={() => {
          setAsking(false);
          void reload();
        }}
      >
        <Form
          fields={[
            { name: 'toRole', label: 'Role', options: roleOptions },
            { name: 'reason', label: 'Why do you need it?', hint: 'At least 10 characters.', ...rules.reason },
          ]}
          submit="Send request"
          success="Sent for approval."
          onSubmit={(v) => api.post('role-requests', v)}
        />
      </Dialog>
    </Page>
  );
}

const userState = (u: any): [string, Tone] =>
  !u.active
    ? ['Disabled', 'neutral']
    : u.lockedUntil && new Date(u.lockedUntil) > new Date()
      ? ['Locked', 'bad']
      : u.stale
        ? ['Stale', 'warn']
        : ['Active', 'good'];

export function Users({ user }: { user: User }) {
  const { data, error, reload } = useData<any[]>('users');
  const campaign = useData(can(user, 'role.review') ? 'awareness' : null);
  const [selected, setSelected] = useState<number>();
  const [q, setQ] = useState('');
  const post = (path: string, body?: unknown) => async () => {
    await api.post(path, body);
    await reload();
  };
  const all = data ?? [];
  const found = all.filter((u) => `${u.fullName} ${u.username} ${roleName[u.role]}`.toLowerCase().includes(q.toLowerCase()));
  const target = all.find((u) => u.id === selected);
  return (
    <Page title="Users and access" intro="Each role is reviewed every 90 days. Stale means no sign-in for 90 days.">
      <Status error={error} />
      <div className="mb-4">
        <SearchBox label="Search users" placeholder="Search by name, username or role" value={q} onChange={setQ} />
      </div>
      <Card flush>
        <Table
          label="Users"
          empty={data ? 'No user matches that search.' : 'Loading users…'}
          head={['Person', 'Role', 'Last sign-in', 'Two-step', 'State', '']}
          rows={found.map((u) => (
            <tr key={u.id}>
              <td>
                <span className="flex items-center gap-3">
                  <Avatar name={u.fullName} />
                  <span className="whitespace-nowrap">
                    <span className="block font-semibold">{u.fullName}</span>
                    <span className="block text-xs text-mute">{u.username}</span>
                  </span>
                </span>
              </td>
              <td className="whitespace-nowrap">
                {roleName[u.role]}
                {u.reviewDue && (
                  <span className="ml-2">
                    <Badge tone="warn">Review due</Badge>
                  </span>
                )}
              </td>
              <td className="whitespace-nowrap text-mute">{when(u.lastLoginAt)}</td>
              <td>
                {u.totpEnabled ? (
                  <Badge tone="good" icon={<ShieldCheck />}>
                    On
                  </Badge>
                ) : (
                  <Badge>Not set up</Badge>
                )}
              </td>
              <td>
                <Badge tone={userState(u)[1]}>{userState(u)[0]}</Badge>
              </td>
              <td className="text-right">
                {u.id !== user.id && (can(user, 'users.manage') || can(user, 'role.review')) && (
                  <button className="btn-alt btn-sm" onClick={() => setSelected(u.id)}>
                    Manage<span className="sr-only"> {u.fullName}</span>
                  </button>
                )}
              </td>
            </tr>
          ))}
        />
      </Card>
      {campaign.data && (
        <section className="card mt-5 flex flex-wrap items-center gap-4 p-5">
          <span aria-hidden="true" className="grid size-11 place-items-center rounded-xl bg-warn-soft text-warn">
            <MailWarning className="size-5" />
          </span>
          <div className="min-w-52 flex-1">
            <h2>Phishing awareness exercise</h2>
            <p className="text-mute">
              {campaign.data.clicked} of {campaign.data.sent} practice emails were clicked.
            </p>
          </div>
          <Act
            label="Send practice emails"
            run={async () => {
              await api.post('awareness/campaign');
              await campaign.reload();
            }}
          />
        </section>
      )}
      <Dialog title={`Manage ${target?.fullName ?? ''}`} open={!!target} onClose={() => setSelected(undefined)}>
        {target && (
          <div className="space-y-5">
            {can(user, 'role.review') && target.active && (
              <div>
                <h3 className="mb-1">Access review</h3>
                <p className="mb-3 text-mute">Holds the {roleName[target.role]} role.</p>
                <div className="flex flex-wrap gap-2">
                  <Act label="Confirm role" icon={<Check />} run={post(`access-reviews/${target.id}`, { keep: true })} />
                  {target.role !== 'TECHNICIAN' && (
                    <Act alt label="Revoke role" run={post(`access-reviews/${target.id}`, { keep: false })} />
                  )}
                </div>
              </div>
            )}
            {can(user, 'users.manage') && (
              <>
                <div>
                  <h3 className="mb-3">Account</h3>
                  <div className="flex flex-wrap gap-2">
                    {userState(target)[0] === 'Locked' && <Act alt label="Unlock" run={post(`users/${target.id}/unlock`)} />}
                    <Act
                      alt
                      label={target.active ? 'Disable' : 'Enable'}
                      run={post(`users/${target.id}/active`, { active: !target.active })}
                    />
                    {!target.active && !target.username.startsWith('erased-') && (
                      <Act
                        alt
                        label="Erase personal data"
                        run={async () => {
                          if (confirm(`Permanently erase ${target.fullName}?`)) await post(`users/${target.id}/erase`)();
                        }}
                      />
                    )}
                  </div>
                </div>
                <div className="border-t border-line pt-4">
                  <h3 className="mb-3">Request a role change</h3>
                  <Form
                    fields={[
                      { name: 'toRole', label: 'New role', options: roleOptions, value: target.role },
                      { name: 'reason', label: 'Reason', hint: 'At least 10 characters.', ...rules.reason },
                    ]}
                    submit="Send for approval"
                    success="Another person must approve it."
                    onSubmit={(v) => api.post('role-requests', { ...v, userId: target.id })}
                  />
                </div>
              </>
            )}
          </div>
        )}
      </Dialog>
    </Page>
  );
}

/** Log detail is JSON; show it as readable pairs. */
function Detail({ value }: { value: string }) {
  let pairs: [string, unknown][];
  try {
    pairs = Object.entries(JSON.parse(value));
  } catch {
    return <span className="text-bad">{value}</span>;
  }
  return (
    <span className="flex flex-wrap gap-1.5">
      {pairs.map(([k, v]) => (
        <span key={k} className="rounded-md bg-raised px-1.5 py-0.5 text-xs break-all ring-1 ring-line ring-inset">
          <span className="text-mute">{k} </span>
          {typeof v === 'object' ? JSON.stringify(v) : String(v)}
        </span>
      ))}
    </span>
  );
}

export function Logs() {
  const [category, setCategory] = useState('');
  const [who, setWho] = useState('');
  const [page, setPage] = useState(1);
  const { data, error } = useData(`logs?category=${category}&user=${encodeURIComponent(who)}&page=${page}`);
  const [result, setResult] = useState<any>();
  const check = useAction();
  const pages = Math.max(1, Math.ceil((data?.total ?? 0) / 50));
  const pick = (c: string) => {
    setCategory(c);
    setPage(1);
  };
  return (
    <Page
      title="Audit log"
      intro="An encrypted, chained record of sign-ins, access decisions and changes."
      actions={
        <button className="btn" disabled={check.busy} onClick={() => check.run(async () => setResult(await api.get('logs/verify')))}>
          <ShieldCheck aria-hidden="true" className="size-4" />
          Check integrity
        </button>
      }
    >
      <Status error={error || check.error} />
      {result &&
        (result.intact ? (
          <Status done={`All ${result.checked} entries are intact.`} />
        ) : (
          <Status error={`The log was altered. First broken entry: ${result.brokenAt}.`} />
        ))}
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <Tabs
          label="Category"
          value={category}
          onChange={pick}
          options={['', 'auth', 'access', 'data', 'admin', 'system', 'backup'].map((c) => [c, c ? title(c) : 'All'])}
        />
        <div className="sm:ml-auto">
          <SearchBox
            label="Filter by username"
            placeholder="Exact username"
            value={who}
            onChange={(v) => {
              setWho(v);
              setPage(1);
            }}
          />
        </div>
      </div>
      <Card flush>
        <Table
          label="Audit log"
          empty="No entries match."
          head={['Time', 'User', 'Action', 'Result', 'IP address', 'Detail']}
          rows={(data?.rows ?? []).map((r: any) => (
            <tr key={r.id}>
              <td className="nums whitespace-nowrap text-mute">{when(r.at)}</td>
              <td className="whitespace-nowrap font-medium">{r.username}</td>
              <td className="whitespace-nowrap">
                <span className="block font-medium">{r.action}</span>
                <span className="block text-xs text-mute">{r.category}</span>
              </td>
              <td>
                <Badge tone={r.result === 'ok' ? 'good' : 'bad'}>{r.result}</Badge>
              </td>
              <td className="nums text-mute">{r.ip}</td>
              <td className="min-w-64">
                <Detail value={r.detail} />
              </td>
            </tr>
          ))}
        />
      </Card>
      <nav className="mt-4 flex items-center justify-end gap-3" aria-label="Pages">
        <span className="mr-auto text-[13px] text-mute">
          {data?.total ?? 0} entries. Page {page} of {pages}
        </span>
        <button className="btn-alt btn-sm" disabled={page <= 1} onClick={() => setPage(page - 1)}>
          Newer
        </button>
        <button className="btn-alt btn-sm" disabled={page >= pages} onClick={() => setPage(page + 1)}>
          Older
        </button>
      </nav>
    </Page>
  );
}

export function Alerts() {
  const alerts = useData<any[]>('alerts');
  const trends = useData('security/trends');
  const [show, setShow] = useState<'open' | 'all'>('open');
  const series = lastDays(trends.data?.rows ?? []);
  const all = alerts.data ?? [];
  const open = all.filter((a) => !a.acknowledgedAt);
  const shown = show === 'open' ? open : all;
  return (
    <Page
      title="Security alerts"
      intro="Alerts left unacknowledged for 30 minutes are escalated to administrators."
      actions={
        <Tabs
          label="Which alerts"
          value={show}
          onChange={setShow}
          options={[
            ['open', 'Open', open.length],
            ['all', 'All', all.length],
          ]}
        />
      }
    >
      <Status error={alerts.error || trends.error} />
      <h2 className="mb-3">Last 14 days</h2>
      <div className="mb-5 grid gap-5 md:grid-cols-3">
        <Card>
          <Columns title="Failed sign-ins" days={series.days} values={series.failed} tone="bad" />
        </Card>
        <Card>
          <Columns title="Access refused" days={series.days} values={series.denied} tone="bad" />
        </Card>
        <Card>
          <Columns title="Data and admin changes" days={series.days} values={series.changes} tone="brand" />
        </Card>
      </div>
      <Card flush>
        {shown.length === 0 ? (
          <Empty icon={<ShieldCheck />}>No open alerts.</Empty>
        ) : (
          <ul className="[&>li:first-child]:border-t-0">
            {shown.map((a) => {
              const medium = a.severity === 'medium';
              return (
                <li key={a.id} className="flex flex-wrap items-center gap-4 border-t border-line px-5 py-4">
                  <span
                    aria-hidden="true"
                    className={`grid size-10 shrink-0 place-items-center rounded-xl ${medium ? 'bg-warn-soft text-warn' : 'bg-bad-soft text-bad'}`}
                  >
                    {a.severity === 'critical' ? (
                      <Siren className="size-5" />
                    ) : medium ? (
                      <BellRing className="size-5" />
                    ) : (
                      <ShieldAlert className="size-5" />
                    )}
                  </span>
                  <div className="min-w-52 flex-1">
                    <p className="font-semibold">{a.message}</p>
                    <p className="flex flex-wrap items-center gap-2 text-xs text-mute">
                      <Badge tone={medium ? 'warn' : 'bad'}>{a.severity}</Badge>
                      <span>{a.type}</span>
                      <span>{when(a.at)}</span>
                      {a.acknowledgedAt ? <span>Acknowledged by {a.acknowledgedBy}</span> : a.escalatedAt ? <span>Escalated</span> : null}
                    </p>
                  </div>
                  {!a.acknowledgedAt && (
                    <Act
                      alt
                      label="Acknowledge"
                      icon={<Check />}
                      run={async () => {
                        await api.post(`alerts/${a.id}/acknowledge`);
                        await alerts.reload();
                      }}
                    />
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </Card>
    </Page>
  );
}

export function Backups() {
  const { data, error, reload } = useData<any[]>('backups');
  const queue = (type: string) => async () => {
    await api.post('backups', { type });
    await reload();
  };
  const latest = (type: string) => (data ?? []).find((b) => b.type === type);
  const kinds: [string, string, string, ReactNode, string][] = [
    ['full', 'Full backup', 'Daily', <DatabaseBackup key="f" />, 'Back up now (full)'],
    ['incremental', 'Incremental', 'Every hour', <History key="i" />, 'Incremental now'],
    ['restore-test', 'Restore test', 'Weekly', <RotateCcw key="r" />, 'Test a restore'],
  ];
  const tone = (s?: string): Tone => (s === 'ok' ? 'good' : s === 'failed' ? 'bad' : s === 'disposed' || !s ? 'neutral' : 'warn');
  return (
    <Page
      title="Backups"
      intro="Copies are encrypted. The offsite copy cannot be changed for 30 days."
      actions={
        <button className="btn-alt" onClick={() => void reload()}>
          <RefreshCw aria-hidden="true" className="size-4" />
          Refresh
        </button>
      }
    >
      <Status error={error} />
      <div className="mb-5 grid gap-5 md:grid-cols-3">
        {kinds.map(([type, name, every, icon, button]) => {
          const b = latest(type);
          return (
            <section key={type} className="card flex flex-col p-5">
              <div className="flex items-center gap-3">
                <span aria-hidden="true" className="grid size-10 place-items-center rounded-xl bg-brand-soft text-brand *:size-5">
                  {icon}
                </span>
                <div>
                  <h2>{name}</h2>
                  <p className="text-xs text-mute">{every}</p>
                </div>
                <span className="ml-auto">
                  <Badge tone={tone(b?.status)}>{b?.status ?? 'none yet'}</Badge>
                </span>
              </div>
              <p className="my-4 text-[13px] text-mute">{b ? `Last run ${when(b.createdAt)}` : 'Has not run yet.'}</p>
              <div className="mt-auto">
                <Act alt label={button} run={queue(type)} />
              </div>
            </section>
          );
        })}
      </div>
      <Card title="History" flush>
        <Table
          label="Backup runs"
          empty="No backups yet."
          head={['Requested', 'Type', 'Status', 'Offsite', 'Size', 'Result', 'By']}
          rows={(data ?? []).map((b) => (
            <tr key={b.id}>
              <td className="nums whitespace-nowrap text-mute">{when(b.createdAt)}</td>
              <td className="whitespace-nowrap font-medium">{b.type}</td>
              <td>
                <Badge tone={tone(b.status)}>{b.status}</Badge>
              </td>
              <td>{b.type === 'restore-test' ? '' : b.offsite ? 'Yes' : 'No'}</td>
              <td className="nums whitespace-nowrap">{b.size ? `${(b.size / 1048576).toFixed(1)} MB` : ''}</td>
              <td className="min-w-52 text-[13px] text-mute">{b.message}</td>
              <td className="whitespace-nowrap">{b.requestedBy}</td>
            </tr>
          ))}
        />
      </Card>
    </Page>
  );
}

/** "Edge on Windows" reads better than a user-agent string. */
function device(agent: string) {
  const browser =
    [
      ['Edg/', 'Edge'],
      ['Firefox/', 'Firefox'],
      ['Chrome/', 'Chrome'],
      ['Safari/', 'Safari'],
    ].find(([k]) => agent.includes(k))?.[1] ?? 'Unknown browser';
  const system = [
    ['Android', 'Android'],
    ['iPhone', 'iPhone'],
    ['Windows', 'Windows'],
    ['Mac OS', 'macOS'],
    ['Linux', 'Linux'],
  ].find(([k]) => agent.includes(k))?.[1];
  return { name: system ? `${browser} on ${system}` : browser, mobile: system === 'Android' || system === 'iPhone' };
}

export function Account({ reloadUser }: { reloadUser: () => Promise<void> }) {
  const { data, error, reload } = useData('account');
  const [codes, setCodes] = useState<string[]>();
  const key = useAction();
  if (!data)
    return (
      <Page title="Your account">
        <Status error={error} />
      </Page>
    );
  return (
    <Page title="Your account" intro={`${data.user.username}, ${data.user.email}`}>
      <Stats>
        <Stat label="Role" value={<span className="text-lg">{roleName[data.user.role]}</span>} icon={<UserCog />} to="/roles" />
        <Stat label="Two-step sign-in" value={<span className="text-lg">On</span>} icon={<LockKeyhole />} tone="good" />
        <Stat label="Backup codes left" value={data.codesLeft} icon={<KeyRound />} tone={data.codesLeft < 3 ? 'warn' : 'brand'} />
        <Stat label="Fingerprint devices" value={data.passkeys.length} icon={<Fingerprint />} />
      </Stats>
      <div className="grid items-start gap-5 xl:grid-cols-2">
        <Card title="Profile">
          <Form
            fields={[{ name: 'fullName', label: 'Full name', value: data.user.fullName }]}
            submit="Save name"
            success="Saved."
            reset={false}
            onSubmit={async (v) => {
              await api.put('account/profile', v);
              await reloadUser();
            }}
          />
          <div className="mt-6 border-t border-line pt-5">
            <h3 className="mb-1">Fingerprint or face</h3>
            <p className="mb-3 text-mute">
              {data.passkeys.length ? `${data.passkeys.length} device(s) set up.` : 'Not set up.'} Your authenticator app always works as a
              fallback.
            </p>
            <button
              className="btn-alt btn-sm"
              disabled={key.busy}
              onClick={() =>
                key.run(async () => {
                  const optionsJSON = await api.post('auth/passkey/register-options');
                  await api.post('auth/passkey/register', await startRegistration({ optionsJSON }));
                  await reload();
                }, 'Device added.')
              }
            >
              <Fingerprint aria-hidden="true" className="size-3.5" />
              Add this device
            </button>
            <Status error={key.error} done={key.done} />
            {data.passkeys.length > 0 && (
              <ul className="mt-3 space-y-2">
                {data.passkeys.map((p: any, idx: number) => (
                  <li key={p.id} className="flex items-center justify-between gap-3 rounded-lg bg-raised px-3 py-2 text-xs">
                    <span>
                      Device #{idx + 1} · added {when(p.createdAt)}
                    </span>
                    <Act
                      alt
                      label="Remove passkey"
                      run={async () => {
                        await api.del(`account/passkeys/${encodeURIComponent(p.id)}`);
                        await reload();
                      }}
                    />
                  </li>
                ))}
              </ul>
            )}
          </div>
          <div className="mt-6 border-t border-line pt-5">
            <h3 className="mb-1">Backup codes</h3>
            <p className="mb-3 text-mute">{data.codesLeft} unused codes left.</p>
            <Act
              alt
              label="Make new codes"
              icon={<KeyRound />}
              run={async () => {
                setCodes((await api.post('auth/mfa/backup-codes')).backupCodes);
                await reload();
              }}
            />
            {codes && (
              <ul className="nums mt-3 grid grid-cols-2 gap-2 font-semibold">
                {codes.map((c) => (
                  <li key={c} className="rounded-lg bg-raised px-3 py-1.5 text-center">
                    {c}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </Card>
        <Card title="Change password">
          <Form
            fields={[]}
            words={personalWords(data.user.fullName, data.user.username, data.user.email)}
            submit="Change password"
            success="Password changed. Other devices were signed out."
            onSubmit={(v) => api.put('account/password', v)}
          >
            <PasswordField label="Current password" name="current" autoComplete="current-password" />
            <PasswordField label="New password" name="next" meter autoComplete="new-password" />
          </Form>
        </Card>
        <Card title="Where you are signed in" className="xl:col-span-2" flush>
          <ul>
            {data.sessions.map((s: any) => {
              const d = device(s.userAgent ?? '');
              return (
                <li key={s.id} className="flex flex-wrap items-center gap-3 border-t border-line px-5 py-3.5">
                  <span aria-hidden="true" className="grid size-10 place-items-center rounded-xl bg-raised text-mute">
                    {d.mobile ? <Smartphone className="size-5" /> : <Laptop className="size-5" />}
                  </span>
                  <div className="min-w-40 flex-1">
                    <p className="font-semibold">{d.name}</p>
                    <p className="text-xs text-mute">
                      {s.ip}, last active {when(s.lastSeenAt)}
                    </p>
                  </div>
                  {s.id === data.currentSession ? (
                    <Badge tone="good">This device</Badge>
                  ) : (
                    <Act
                      alt
                      label="Sign out device"
                      run={async () => {
                        await api.del(`account/sessions/${s.id}`);
                        await reload();
                      }}
                    />
                  )}
                </li>
              );
            })}
          </ul>
        </Card>
      </div>
    </Page>
  );
}

const guidance: [string, ReactNode, string[]][] = [
  [
    'Phishing',
    <MailWarning key="p" />,
    [
      'Be wary of urgency, threats and unexpected links.',
      'Check the sender and the address before typing a password.',
      'GuardedParts never asks for your password or code by email.',
    ],
  ],
  [
    'Passwords',
    <KeyRound key="k" />,
    [
      'Use a long passphrase you use nowhere else.',
      'A password manager is safer than a notebook or a shared file.',
      'Never share an account; every action is recorded against it.',
    ],
  ],
  [
    'Two-step sign-in',
    <LockKeyhole key="l" />,
    ['Never read a code out to anyone.', 'Keep backup codes somewhere offline.', 'Report a lost phone the same day.'],
  ],
  [
    'Reporting an incident',
    <Siren key="s" />,
    [
      'Tell the Security Auditor at once if you clicked a bad link, lost a device or saw stock records you did not expect.',
      'Do not delete emails or try to investigate yourself.',
      'Reporting your own mistake quickly is always the right call.',
    ],
  ],
  [
    'Acceptable use',
    <ScrollText key="a" />,
    ['Use GuardedParts only for store work.', 'Look up and export only what your task needs.', 'Sign out on shared computers.'],
  ],
];

export const Guidance = () => (
  <Page title="Security guidance" intro="Five habits that keep the store's records trustworthy.">
    <div className="grid gap-5 md:grid-cols-2">
      {guidance.map(([name, icon, items]) => (
        <section key={name} className="card p-5">
          <span aria-hidden="true" className="mb-3 grid size-10 place-items-center rounded-xl bg-brand-soft text-brand *:size-5">
            {icon}
          </span>
          <h2 className="mb-3">{name}</h2>
          <ul className="space-y-2 text-mute">
            {items.map((i) => (
              <li key={i} className="flex gap-2.5">
                <Check aria-hidden="true" className="mt-1 size-3.5 shrink-0 text-good" />
                {i}
              </li>
            ))}
          </ul>
        </section>
      ))}
      <section className="flex flex-col justify-center rounded-card bg-navy p-6 text-white">
        <LifeBuoy aria-hidden="true" className="mb-3 size-8 text-amber" />
        <h2 className="mb-1">Something looks wrong?</h2>
        <p className="text-[#b9c2e6]">Tell the Security Auditor straight away. Early reports limit the damage.</p>
      </section>
    </div>
  </Page>
);

import {
  ArrowDownToLine,
  ArrowUpFromLine,
  BellRing,
  Boxes,
  Check,
  ClipboardList,
  DatabaseBackup,
  Download,
  FileText,
  Hand,
  PackageX,
  Paperclip,
  Pencil,
  Plus,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  TriangleAlert,
  Undo2,
  UserCog,
  Wallet,
  X,
} from 'lucide-react';
import { ReactNode, useState } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { api } from '../api';
import {
  Avatar,
  Badge,
  Card,
  Dialog,
  Empty,
  Form,
  Input,
  Page,
  SearchBox,
  Stat,
  Stats,
  Status,
  Table,
  Tabs,
  Tone,
  money,
  useAction,
  useData,
  when,
} from '../ui';
import { Columns, Meter, Ranked, RackMap, health, lastDays } from '../viz';
import { rules } from '../rules';
import type { User } from '../main';

const can = (u: User, p: string) => u.permissions.includes(p);

const requestState: Record<string, [string, Tone]> = {
  PENDING: ['Waiting', 'warn'],
  APPROVED: ['Approved', 'brand'],
  DECLINED: ['Declined', 'bad'],
  ISSUED: ['Issued', 'good'],
};
const State = ({ value }: { value: string }) => <Badge tone={requestState[value]?.[1]}>{requestState[value]?.[0] ?? value}</Badge>;

function StockBadge({ part }: { part: { stock: number; reorderLevel: number } }) {
  const h = health(part);
  return h === 'ok' ? <Badge tone="good">Healthy</Badge> : h === 'low' ? <Badge tone="warn">Low</Badge> : <Badge tone="bad">Out</Badge>;
}

function Decide({ path, reload }: { path: string; reload: () => void }) {
  const a = useAction();
  const send = (approve: boolean) =>
    a.run(async () => {
      await api.post(path, { approve });
      reload();
    });
  return (
    <div>
      <span className="flex justify-end gap-2">
        <button className="btn btn-sm" disabled={a.busy} onClick={() => send(true)}>
          <Check aria-hidden="true" className="size-3.5" />
          Approve
        </button>
        <button className="btn-alt btn-sm" disabled={a.busy} onClick={() => send(false)}>
          <X aria-hidden="true" className="size-3.5" />
          Decline
        </button>
      </span>
      <Status error={a.error} />
    </div>
  );
}

function Issue({ id, reload }: { id: number; reload: () => void }) {
  const a = useAction();
  return (
    <div>
      <button
        className="btn btn-sm"
        disabled={a.busy}
        onClick={() =>
          a.run(async () => {
            await api.post(`requests/${id}/issue`);
            reload();
          })
        }
      >
        <ArrowUpFromLine aria-hidden="true" className="size-3.5" />
        Issue
      </button>
      <Status error={a.error} />
    </div>
  );
}

/** One thing waiting for the signed-in person, with the buttons that deal with it. */
function Task({ who, title, detail, children }: { who: string; title: ReactNode; detail: ReactNode; children?: ReactNode }) {
  return (
    <li className="flex flex-wrap items-center gap-3 border-t border-line px-5 py-3.5">
      <Avatar name={who} />
      <div className="min-w-40 flex-1">
        <p className="font-semibold">{title}</p>
        <p className="text-[13px] text-mute">{detail}</p>
      </div>
      {children}
    </li>
  );
}

function LowStock({ parts }: { parts: any[] }) {
  const low = parts
    .filter((p) => p.stock <= p.reorderLevel)
    .sort((a, b) => a.stock / (a.reorderLevel || 1) - b.stock / (b.reorderLevel || 1));
  if (!low.length) return <Empty>Every part is above its reorder level.</Empty>;
  return (
    <ul>
      {low.map((p) => (
        <li key={p.id} className="grid grid-cols-[auto_1fr_auto] items-center gap-x-3 gap-y-1 border-t border-line px-5 py-3">
          <span className="shelf">{p.location}</span>
          <span className="min-w-0">
            <Link className="link block truncate" to={`/parts/${p.id}`}>
              {p.name}
            </Link>
            <span className="block truncate text-xs text-mute">{p.supplier?.name ?? 'No supplier set'}</span>
          </span>
          <span className="text-right">
            <b className={`nums ${p.stock === 0 ? 'text-bad' : 'text-warn'}`}>{p.stock}</b>
            <span className="nums text-xs text-mute"> of {p.reorderLevel}</span>
          </span>
          <span className="col-span-2 col-start-2">
            <Meter stock={p.stock} reorderLevel={p.reorderLevel} />
          </span>
        </li>
      ))}
    </ul>
  );
}

const stockValue = (parts: any[]) => parts.reduce((s, p) => s + Number(p.price) * p.stock, 0);
const byCategory = (parts: any[]): [string, number][] =>
  Object.entries(
    parts.reduce<Record<string, number>>((m, p) => ({ ...m, [p.category]: (m[p.category] ?? 0) + Number(p.price) * p.stock }), {}),
  ).sort((a, b) => b[1] - a[1]);

/** The home screen: what needs this person, then the state of the store or of its security. */
export function Today({ user }: { user: User }) {
  const stock = can(user, 'parts.read');
  const parts = useData<any[]>(stock ? 'parts' : null);
  const requests = useData<any[]>(stock ? 'requests' : null);
  const adjustments = useData<any[]>(can(user, 'adjustment.decide') ? 'adjustments' : null);
  const roles = useData<any[]>('role-requests');
  const alerts = useData<any[]>(can(user, 'alerts.manage') ? 'alerts' : null);
  const trends = useData(can(user, 'alerts.manage') ? 'security/trends' : null);
  const backups = useData<any[]>(can(user, 'backups.manage') ? 'backups' : null);

  const mine = (requests.data ?? []).filter((r) =>
    user.role === 'MANAGER' ? r.status === 'PENDING' : user.role === 'STOREKEEPER' ? r.status === 'APPROVED' : true,
  );
  const corrections = (adjustments.data ?? []).filter((a) => a.status === 'PENDING');
  const open = (alerts.data ?? []).filter((a) => !a.acknowledgedAt);
  const decisions = (roles.data ?? []).filter((r) => r.canDecide);
  const all = parts.data ?? [];
  const low = all.filter((p) => health(p) === 'low').length;
  const out = all.filter((p) => health(p) === 'out').length;
  const series = lastDays(trends.data?.rows ?? []);
  const lastBackup = (backups.data ?? []).find((b) => b.type !== 'restore-test' && b.status === 'ok');
  const reload = () => {
    void requests.reload();
    void adjustments.reload();
    void parts.reload();
  };

  const hour = new Date().getHours();
  const greeting = `Good ${hour < 12 ? 'morning' : hour < 18 ? 'afternoon' : 'evening'}, ${user.fullName.split(' ')[0]}`;
  const waiting =
    user.role === 'MANAGER' ? 'Waiting for your approval' : user.role === 'STOREKEEPER' ? 'Approved, ready to issue' : 'Your requests';

  return (
    <Page
      title={greeting}
      intro={new Date().toLocaleDateString('en-GB', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' })}
      actions={
        can(user, 'request.create') && (
          <Link className="btn" to="/parts">
            <Hand aria-hidden="true" className="size-4" />
            Request a part
          </Link>
        )
      }
    >
      <Status error={parts.error || requests.error || roles.error || alerts.error} />
      {stock && (
        <>
          <Stats>
            <Stat label="Stock on hand" value={money(stockValue(all))} note={`${all.length} parts tracked`} icon={<Wallet />} to="/parts" />
            <Stat
              label="Running low"
              value={low}
              note="At or below reorder level"
              icon={<TriangleAlert />}
              tone="warn"
              to="/parts?show=low"
            />
            <Stat
              label="Out of stock"
              value={out}
              note={out ? 'Order these first' : 'Nothing is empty'}
              icon={<PackageX />}
              tone={out ? 'bad' : 'good'}
              to="/parts?show=out"
            />
            <Stat
              label={user.role === 'TECHNICIAN' ? 'Open requests' : 'Waiting for you'}
              value={
                user.role === 'TECHNICIAN'
                  ? mine.filter((r) => r.status === 'PENDING' || r.status === 'APPROVED').length
                  : mine.length + corrections.length
              }
              note="Requests and corrections"
              icon={<ClipboardList />}
              to="/requests"
            />
          </Stats>
          <div className="grid items-start gap-5 xl:grid-cols-[1.25fr_1fr]">
            <div className="min-w-0 space-y-5">
              <Card title={waiting} flush>
                {mine.length + corrections.length === 0 ? (
                  <Empty>Nothing waiting. You are up to date.</Empty>
                ) : (
                  <ul>
                    {mine.slice(0, 6).map((r) => (
                      <Task
                        key={`r${r.id}`}
                        who={r.requester ?? '?'}
                        title={
                          <>
                            {r.quantity} ×{' '}
                            <Link className="link" to={`/parts/${r.partId}`}>
                              {r.part?.name}
                            </Link>
                          </>
                        }
                        detail={`${r.requester}, for ${r.purpose}`}
                      >
                        {r.status === 'PENDING' && can(user, 'request.decide') ? (
                          <Decide path={`requests/${r.id}/decision`} reload={reload} />
                        ) : r.status === 'APPROVED' && can(user, 'request.issue') ? (
                          <Issue id={r.id} reload={reload} />
                        ) : (
                          <State value={r.status} />
                        )}
                      </Task>
                    ))}
                    {corrections.map((c) => (
                      <Task
                        key={`a${c.id}`}
                        who={c.requester ?? '?'}
                        title={
                          <>
                            Correct{' '}
                            <Link className="link" to={`/parts/${c.partId}`}>
                              {c.part?.name}
                            </Link>{' '}
                            by {c.delta > 0 ? `+${c.delta}` : c.delta}
                          </>
                        }
                        detail={`${c.requester}: ${c.reason}`}
                      >
                        <Decide path={`adjustments/${c.id}/decision`} reload={reload} />
                      </Task>
                    ))}
                  </ul>
                )}
              </Card>
              <Card title="Reorder soon" flush>
                <LowStock parts={all} />
              </Card>
            </div>
            <div className="min-w-0 space-y-5">
              <Card title="Rack map" aside="Tap a bay to open it">
                {all.length ? <RackMap parts={all} /> : <Empty icon={<Boxes />}>No parts on the shelves yet.</Empty>}
              </Card>
              <Card title="Stock value by category">
                <Ranked rows={byCategory(all)} format={money} />
              </Card>
            </div>
          </div>
        </>
      )}
      {!stock && (
        <>
          <Stats>
            <Stat
              label="Open alerts"
              value={open.length}
              note={open.length ? 'Acknowledge within 30 minutes' : 'All handled'}
              icon={<BellRing />}
              tone={open.length ? 'bad' : 'good'}
              to="/alerts"
            />
            <Stat
              label="Failed sign-ins"
              value={series.failed.reduce((a, b) => a + b, 0)}
              note="Last 14 days"
              icon={<ShieldAlert />}
              tone="warn"
              to="/alerts"
            />
            <Stat label="Role requests" value={decisions.length} note="Waiting for your decision" icon={<UserCog />} to="/roles" />
            {backups.data ? (
              <Stat
                label="Last backup"
                value={lastBackup ? (when(lastBackup.createdAt).split(', ')[1] ?? when(lastBackup.createdAt)) : 'None'}
                note={lastBackup ? `${when(lastBackup.createdAt).split(', ')[0]}, ${lastBackup.type}` : 'Run one now'}
                icon={<DatabaseBackup />}
                tone={lastBackup ? 'good' : 'bad'}
                to="/backups"
              />
            ) : (
              <Stat
                label="Access refused"
                value={series.denied.reduce((a, b) => a + b, 0)}
                note="Last 14 days"
                icon={<ShieldCheck />}
                to="/logs"
              />
            )}
          </Stats>
          <div className="grid items-start gap-5 xl:grid-cols-[1.25fr_1fr]">
            <Card
              title="Open security alerts"
              aside={
                <Link className="link" to="/alerts">
                  All alerts
                </Link>
              }
              flush
            >
              {open.length === 0 ? (
                <Empty icon={<ShieldCheck />}>No open alerts.</Empty>
              ) : (
                <ul>
                  {open.slice(0, 7).map((a) => (
                    <li key={a.id} className="flex flex-wrap items-center gap-3 border-t border-line px-5 py-3.5">
                      <Badge tone={a.severity === 'medium' ? 'warn' : 'bad'}>{a.severity}</Badge>
                      <Link className="link min-w-40 flex-1" to="/alerts">
                        {a.message}
                      </Link>
                      <span className="text-xs text-mute">{when(a.at)}</span>
                    </li>
                  ))}
                </ul>
              )}
            </Card>
            <Card title="Last 14 days">
              <div className="space-y-6">
                <Columns title="Failed sign-ins" days={series.days} values={series.failed} tone="bad" />
                <Columns title="Access refused" days={series.days} values={series.denied} tone="bad" />
                <Columns title="Data and admin changes" days={series.days} values={series.changes} tone="brand" />
              </div>
            </Card>
          </div>
        </>
      )}
    </Page>
  );
}

function RequestTable({ user, rows, reload, empty }: { user: User; rows: any[]; reload: () => void; empty: string }) {
  return (
    <Table
      label="Part requests"
      empty={empty}
      head={['Part', 'Quantity', 'Requested by', 'For', 'When', 'Status', '']}
      rows={rows.map((r) => (
        <tr key={r.id}>
          <td>
            <Link className="link" to={`/parts/${r.partId}`}>
              {r.part?.name}
            </Link>
          </td>
          <td className="nums font-semibold">{r.quantity}</td>
          <td>
            <span className="flex items-center gap-2 whitespace-nowrap">
              <Avatar name={r.requester ?? '?'} size="sm" />
              {r.requester}
            </span>
          </td>
          <td className="min-w-40 text-mute">{r.purpose}</td>
          <td className="whitespace-nowrap text-mute">{when(r.createdAt)}</td>
          <td>
            <State value={r.status} />
          </td>
          <td className="text-right">
            {r.status === 'PENDING' && can(user, 'request.decide') && <Decide path={`requests/${r.id}/decision`} reload={reload} />}
            {r.status === 'APPROVED' && can(user, 'request.issue') && <Issue id={r.id} reload={reload} />}
          </td>
        </tr>
      ))}
    />
  );
}

function AdjustmentTable({ user, rows, reload }: { user: User; rows: any[]; reload: () => void }) {
  return (
    <Table
      label="Stock adjustments"
      empty="No adjustments."
      head={['Part', 'Change', 'Reason', 'Requested by', 'Status', '']}
      rows={rows.map((r) => (
        <tr key={r.id}>
          <td>
            <Link className="link" to={`/parts/${r.partId}`}>
              {r.part?.name}
            </Link>
          </td>
          <td className={`nums font-semibold ${r.delta > 0 ? 'text-good' : 'text-bad'}`}>{r.delta > 0 ? `+${r.delta}` : r.delta}</td>
          <td className="min-w-40 text-mute">{r.reason}</td>
          <td>
            <span className="flex items-center gap-2 whitespace-nowrap">
              <Avatar name={r.requester ?? '?'} size="sm" />
              {r.requester}
            </span>
          </td>
          <td>
            <State value={r.status} />
          </td>
          <td className="text-right">
            {r.status === 'PENDING' && can(user, 'adjustment.decide') && <Decide path={`adjustments/${r.id}/decision`} reload={reload} />}
          </td>
        </tr>
      ))}
    />
  );
}

export function Requests({ user }: { user: User }) {
  const requests = useData<any[]>('requests');
  const adjustments = useData<any[]>(user.role === 'TECHNICIAN' ? null : 'adjustments');
  const [tab, setTab] = useState<'parts' | 'corrections'>('parts');
  const waiting = (rows?: any[]) => (rows ?? []).filter((r) => r.status === 'PENDING').length;
  return (
    <Page
      title="Requests"
      intro="Parts asked for by technicians, and stock corrections awaiting approval."
      actions={
        adjustments.data && (
          <Tabs
            label="Kind of request"
            value={tab}
            onChange={setTab}
            options={[
              ['parts', 'Part requests', waiting(requests.data)],
              ['corrections', 'Corrections', waiting(adjustments.data)],
            ]}
          />
        )
      }
    >
      <Status error={requests.error || adjustments.error} />
      <Card flush>
        {tab === 'parts' ? (
          <RequestTable
            user={user}
            rows={requests.data ?? []}
            reload={requests.reload}
            empty="No part requests yet. Open a part to request it."
          />
        ) : (
          <AdjustmentTable user={user} rows={adjustments.data ?? []} reload={adjustments.reload} />
        )}
      </Card>
    </Page>
  );
}

const partFields = (p?: any): Input[] => [
  { name: 'partNumber', label: 'Part number', value: p?.partNumber, placeholder: 'BRG-6204', ...rules.partNumber },
  { name: 'name', label: 'Name', value: p?.name },
  { name: 'category', label: 'Category', value: p?.category },
  { name: 'unit', label: 'Unit', value: p?.unit ?? 'piece' },
  { name: 'price', label: 'Unit price (ETB)', type: 'number', min: 0, value: p ? Number(p.price) : undefined },
  { name: 'location', label: 'Shelf', value: p?.location, hint: 'Aisle, bay and level, like A-03-2', ...rules.shelf },
  { name: 'reorderLevel', label: 'Reorder at', type: 'number', min: 0, value: p?.reorderLevel },
  { name: 'supplier', label: 'Supplier', value: p?.supplier?.name, optional: true },
];
const toPart = (v: Record<string, string>) => ({ ...v, price: Number(v.price), reorderLevel: Number(v.reorderLevel) });

export function Parts({ user }: { user: User }) {
  const { data, error } = useData<any[]>('parts');
  const [params] = useSearchParams();
  const [q, setQ] = useState(params.get('q') ?? '');
  const [show, setShow] = useState<'all' | 'low' | 'out'>((params.get('show') as 'low' | 'out') ?? 'all');
  const [adding, setAdding] = useState(false);
  const go = useNavigate();
  const all = data ?? [];
  const found = all.filter(
    (p) =>
      (show === 'all' || health(p) === show) &&
      `${p.name} ${p.partNumber} ${p.location} ${p.category}`.toLowerCase().includes(q.toLowerCase()),
  );
  return (
    <Page
      title="Parts"
      intro={`${all.length} parts on the shelves.`}
      actions={
        can(user, 'parts.write') && (
          <button className="btn" onClick={() => setAdding(true)}>
            <Plus aria-hidden="true" className="size-4" />
            Add part
          </button>
        )
      }
    >
      <Status error={error} />
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <SearchBox label="Search parts" placeholder="Search by name, number, shelf or category" value={q} onChange={setQ} />
        <div className="sm:ml-auto">
          <Tabs
            label="Stock level"
            value={show}
            onChange={setShow}
            options={[
              ['all', 'All', all.length],
              ['low', 'Low', all.filter((p) => health(p) === 'low').length],
              ['out', 'Out', all.filter((p) => health(p) === 'out').length],
            ]}
          />
        </div>
      </div>
      <Card flush>
        <Table
          label="Parts"
          empty={data ? 'No part matches that search.' : 'Loading parts…'}
          head={[
            'Shelf',
            'Part',
            { label: 'Category', className: 'hidden md:table-cell' },
            'In stock',
            { label: 'Level', className: 'hidden sm:table-cell' },
            { label: 'Unit price', className: 'hidden lg:table-cell text-right' },
          ]}
          rows={found.map((p) => (
            <tr key={p.id} className="cursor-pointer" onClick={() => go(`/parts/${p.id}`)}>
              <td>
                <span className="shelf">{p.location}</span>
              </td>
              <td>
                <Link className="link block break-words" to={`/parts/${p.id}`} onClick={(e) => e.stopPropagation()}>
                  {p.name}
                </Link>
                <span className="block text-xs text-mute">{p.partNumber}</span>
              </td>
              <td className="hidden text-mute md:table-cell">{p.category}</td>
              <td className="whitespace-nowrap">
                <b className="nums text-base">{p.stock}</b> <span className="text-xs text-mute">{p.unit}</span>
                <span className="mt-1 block sm:hidden">
                  <StockBadge part={p} />
                </span>
              </td>
              <td className="hidden w-48 sm:table-cell">
                <span className="flex items-center gap-3">
                  <Meter stock={p.stock} reorderLevel={p.reorderLevel} />
                  <StockBadge part={p} />
                </span>
              </td>
              <td className="nums hidden text-right whitespace-nowrap lg:table-cell">{money(Number(p.price))}</td>
            </tr>
          ))}
        />
      </Card>
      <Dialog title="Add part" open={adding} onClose={() => setAdding(false)}>
        <Form fields={partFields()} submit="Add part" onSubmit={async (v) => go(`/parts/${(await api.post('parts', toPart(v))).id}`)} />
      </Dialog>
    </Page>
  );
}

const kinds: Record<string, [string, typeof Undo2]> = {
  RECEIVE: ['Received', ArrowDownToLine],
  ISSUE: ['Issued', ArrowUpFromLine],
  RETURN: ['Returned', Undo2],
  ADJUST: ['Count correction', SlidersHorizontal],
};

export function BinCard({ user }: { user: User }) {
  const { id } = useParams();
  const { data, error, reload } = useData(`parts/${id}`);
  const [open, setOpen] = useState<'' | 'RECEIVE' | 'RETURN' | 'adjust' | 'request' | 'edit' | 'file'>('');
  const file = useAction();
  if (!data)
    return (
      <Page title="Bin card">
        <Status error={error} />
        <p className="text-mute">{error ? '' : 'Loading…'}</p>
      </Page>
    );
  const { part, entries } = data;
  const close = () => {
    setOpen('');
    void reload();
  };
  const quantity: Input = { name: 'quantity', label: 'Quantity', type: 'number', min: 1 };
  const facts: [string, ReactNode][] = [
    ['Category', part.category],
    ['Unit', part.unit],
    ['Unit price', money(Number(part.price))],
    ['Value on hand', money(Number(part.price) * part.stock)],
    ['Supplier', part.supplier?.name ?? 'Not set'],
  ];
  const sound = entries.every((e: any) => e.verified);
  return (
    <>
      <p className="mb-3 text-[13px] text-mute">
        <Link className="link" to="/parts">
          Parts
        </Link>{' '}
        / {part.partNumber}
      </p>
      <section className="card mb-5 overflow-hidden">
        <div className="flex flex-wrap items-center gap-5 p-5 sm:p-6">
          <span className="grid size-24 place-items-center rounded-2xl bg-amber text-center text-[#241800]">
            <span className="leading-tight">
              <span className="block text-[11px] font-semibold">Shelf</span>
              <b className="nums block text-xl">{part.location}</b>
            </span>
          </span>
          <div className="min-w-52 flex-1">
            <h1 className="break-words">{part.name}</h1>
            <p className="text-mute">{part.partNumber}</p>
            <div className="mt-2">
              <StockBadge part={part} />
            </div>
          </div>
          <div className="w-full sm:w-56">
            <p className="flex items-baseline gap-2">
              <b className="nums text-5xl leading-none font-semibold tracking-tight">{part.stock}</b>
              <span className="text-mute">in stock</span>
            </p>
            <div className="mt-3">
              <Meter stock={part.stock} reorderLevel={part.reorderLevel} />
            </div>
            <p className="mt-1.5 text-xs text-mute">Reorder at {part.reorderLevel}</p>
          </div>
        </div>
        <dl className="grid grid-cols-2 gap-px border-t border-line bg-line sm:grid-cols-5">
          {facts.map(([k, v]) => (
            <div key={k} className="bg-surface px-5 py-3 last:max-sm:col-span-2">
              <dt className="text-xs text-mute">{k}</dt>
              <dd className="font-semibold">{v}</dd>
            </div>
          ))}
        </dl>
      </section>
      <div className="mb-5 flex flex-wrap gap-2">
        {can(user, 'request.create') && (
          <button className="btn" onClick={() => setOpen('request')}>
            <Hand aria-hidden="true" className="size-4" />
            Request this part
          </button>
        )}
        {can(user, 'stock.move') && (
          <button className="btn" onClick={() => setOpen('RECEIVE')}>
            <ArrowDownToLine aria-hidden="true" className="size-4" />
            Receive stock
          </button>
        )}
        {can(user, 'stock.move') && (
          <button className="btn-alt" onClick={() => setOpen('RETURN')}>
            <Undo2 aria-hidden="true" className="size-4" />
            Return
          </button>
        )}
        {can(user, 'adjustment.request') && (
          <button className="btn-alt" onClick={() => setOpen('adjust')}>
            <SlidersHorizontal aria-hidden="true" className="size-4" />
            Request adjustment
          </button>
        )}
        {can(user, 'parts.write') && (
          <button className="btn-alt" onClick={() => setOpen('edit')}>
            <Pencil aria-hidden="true" className="size-4" />
            Edit details
          </button>
        )}
        {can(user, 'parts.write') && (
          <button className="btn-alt" onClick={() => setOpen('file')}>
            <Paperclip aria-hidden="true" className="size-4" />
            Attach datasheet
          </button>
        )}
        {part.fileName && (
          <button className="btn-alt" onClick={() => file.run(() => api.download(`parts/${id}/file`, part.fileName))}>
            <FileText aria-hidden="true" className="size-4" />
            Download datasheet
          </button>
        )}
      </div>
      <Status error={error || file.error} />
      <Card
        title="Stock history"
        flush
        aside={
          sound ? (
            <Badge tone="good" icon={<ShieldCheck />}>
              Record intact
            </Badge>
          ) : (
            <Badge tone="bad" icon={<ShieldAlert />}>
              Record altered
            </Badge>
          )
        }
      >
        <Table
          label="Stock history"
          empty="No stock has moved yet."
          head={['What happened', 'Date', 'Change', 'Balance', 'By', 'Record']}
          rows={entries.map((e: any) => {
            const [name, Icon] = kinds[e.kind] ?? [e.kind, SlidersHorizontal];
            return (
              <tr key={e.id}>
                <td className="min-w-56">
                  <span className="flex items-center gap-3">
                    <span
                      aria-hidden="true"
                      className={`grid size-8 shrink-0 place-items-center rounded-lg ${e.delta > 0 ? 'bg-good-soft text-good' : 'bg-brand-soft text-brand'}`}
                    >
                      <Icon className="size-4" />
                    </span>
                    <span>
                      <span className="block font-semibold">{name}</span>
                      <span className="block text-xs text-mute">
                        {e.note}
                        {e.reference ? ` (${e.reference})` : ''}
                      </span>
                    </span>
                  </span>
                </td>
                <td className="whitespace-nowrap text-mute">{when(e.at)}</td>
                <td className={`nums font-semibold ${e.delta > 0 ? 'text-good' : ''}`}>{e.delta > 0 ? `+${e.delta}` : e.delta}</td>
                <td className="nums text-base font-semibold">{e.balance}</td>
                <td className="whitespace-nowrap text-mute">{e.username}</td>
                <td>
                  {e.verified ? (
                    <Badge tone="good" icon={<Check />}>
                      Verified
                    </Badge>
                  ) : (
                    <Badge tone="bad" icon={<X />}>
                      Seal broken
                    </Badge>
                  )}
                </td>
              </tr>
            );
          })}
        />
      </Card>
      <p className="mt-3 text-xs text-mute">Entries cannot be edited or deleted. To fix a mistake, request an adjustment.</p>

      <Dialog title="Request this part" open={open === 'request'} onClose={close}>
        <Form
          fields={[quantity, { name: 'purpose', label: 'What is it for?' }]}
          submit="Send request"
          success="Request sent to the Store Manager."
          onSubmit={(v) => api.post('requests', { partId: part.id, quantity: Number(v.quantity), purpose: v.purpose })}
        />
      </Dialog>
      <Dialog
        title={open === 'RETURN' ? 'Return to stock' : 'Receive stock'}
        open={open === 'RECEIVE' || open === 'RETURN'}
        onClose={close}
      >
        <Form
          fields={[quantity, { name: 'note', label: 'Note' }, { name: 'reference', label: 'Reference', optional: true }]}
          submit={open === 'RETURN' ? 'Record return' : 'Record receipt'}
          success="Recorded on the bin card."
          onSubmit={(v) => api.post(`parts/${id}/movements`, { ...v, kind: open, quantity: Number(v.quantity) })}
        />
      </Dialog>
      <Dialog title="Request adjustment" open={open === 'adjust'} onClose={close}>
        <Form
          fields={[
            { name: 'delta', label: 'Change', type: 'number', hint: 'Use a minus sign to reduce stock.' },
            { name: 'reason', label: 'Reason' },
          ]}
          submit="Send for approval"
          success="Sent to the Store Manager."
          onSubmit={(v) => api.post('adjustments', { partId: part.id, delta: Number(v.delta), reason: v.reason })}
        />
      </Dialog>
      <Dialog title="Edit details" open={open === 'edit'} onClose={close}>
        <Form
          fields={partFields(part)}
          submit="Save changes"
          success="Saved."
          reset={false}
          onSubmit={(v) => api.put(`parts/${id}`, toPart(v))}
        />
      </Dialog>
      <Dialog title="Attach datasheet" open={open === 'file'} onClose={close}>
        <Form
          fields={[{ name: 'file', label: 'PNG, JPEG or PDF, up to 2 MB', type: 'file' }]}
          submit="Upload"
          success="Uploaded."
          onSubmit={(_, form) => api.post(`parts/${id}/file`, new FormData(form))}
        />
      </Dialog>
    </>
  );
}

export function Reports() {
  const parts = useData<any[]>('parts');
  const a = useAction();
  const all = parts.data ?? [];
  const exports: [string, string, string, string][] = [
    ['Stock list', 'Every part with its shelf, quantity and price.', 'reports/stock.csv?kind=stock', 'stock.csv'],
    ['Movement history', 'Every receipt, issue, return and correction.', 'reports/stock.csv?kind=movements', 'movements.csv'],
  ];
  return (
    <Page title="Reports" intro="Every export is written to the audit log.">
      <Status error={parts.error || a.error} />
      <Stats>
        <Stat label="Stock on hand" value={money(stockValue(all))} icon={<Wallet />} />
        <Stat label="Units on shelves" value={all.reduce((s, p) => s + p.stock, 0)} icon={<Boxes />} />
        <Stat label="Running low" value={all.filter((p) => health(p) === 'low').length} icon={<TriangleAlert />} tone="warn" />
        <Stat label="Out of stock" value={all.filter((p) => health(p) === 'out').length} icon={<PackageX />} tone="bad" />
      </Stats>
      <div className="grid items-start gap-5 xl:grid-cols-2">
        <Card title="Value by category">
          <Ranked rows={byCategory(all)} format={money} />
        </Card>
        <Card title="Export">
          <ul className="space-y-3">
            {exports.map(([title, text, path, name]) => (
              <li key={name} className="flex flex-wrap items-center gap-3 rounded-control border border-line p-4">
                <span className="min-w-48 flex-1">
                  <span className="block font-semibold">{title}</span>
                  <span className="text-[13px] text-mute">{text}</span>
                </span>
                <button className="btn-alt btn-sm" onClick={() => a.run(() => api.download(path, name))}>
                  <Download aria-hidden="true" className="size-3.5" />
                  Export {title.toLowerCase()}
                </button>
              </li>
            ))}
          </ul>
        </Card>
        <Card title="Reorder soon" className="xl:col-span-2" flush>
          <LowStock parts={all} />
        </Card>
      </div>
    </Page>
  );
}

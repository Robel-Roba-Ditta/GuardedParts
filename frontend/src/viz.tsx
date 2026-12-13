/** Stock and security graphics. One hue per series; stock health always carries a number as well as a colour. */
import { Link } from 'react-router-dom';

export type Health = 'ok' | 'low' | 'out';
export const health = (p: { stock: number; reorderLevel: number }): Health =>
  p.stock === 0 ? 'out' : p.stock <= p.reorderLevel ? 'low' : 'ok';

const cell: Record<Health, string> = {
  ok: 'bg-brand-soft text-brand',
  low: 'bg-amber text-[#241800]',
  out: 'bg-bad-soft text-bad ring-2 ring-inset ring-bad',
};
const rank: Record<Health, number> = { ok: 0, low: 1, out: 2 };
const word: Record<Health, string> = { ok: 'in stock', low: 'low', out: 'out of stock' };

/** The store as it stands: one row per aisle, one block per bay, coloured by its weakest shelf. */
export function RackMap({ parts }: { parts: any[] }) {
  const aisles = new Map<string, Map<number, any[]>>();
  for (const p of parts) {
    const [aisle, bay] = p.location.split('-');
    const bays = aisles.get(aisle) ?? new Map<number, any[]>();
    bays.set(Number(bay), [...(bays.get(Number(bay)) ?? []), p]);
    aisles.set(aisle, bays);
  }
  const width = Math.min(8, Math.max(5, ...[...aisles.values()].flatMap((b) => [...b.keys()])));
  return (
    <>
      <div className="overflow-x-auto pb-1">
        <div className="min-w-[19rem] space-y-2">
          {[...aisles].sort(([a], [b]) => a.localeCompare(b)).map(([aisle, bays]) => (
            <div key={aisle} className="flex items-stretch gap-2">
              <span className="grid w-6 shrink-0 place-items-center text-[13px] font-bold text-mute">
                <span className="sr-only">Aisle </span>{aisle}
              </span>
              <div className="grid flex-1 gap-2 border-b-2 border-edge pb-2" style={{ gridTemplateColumns: `repeat(${width}, minmax(0, 1fr))` }}>
                {Array.from({ length: width }, (_, i) => {
                  const here = bays.get(i + 1);
                  if (!here) return <span key={i} aria-hidden="true" className="h-12 rounded-lg border border-dashed border-line" />;
                  const worst = here.reduce((a, b) => (rank[health(b)] > rank[health(a)] ? b : a));
                  const code = `${aisle}-${String(i + 1).padStart(2, '0')}`;
                  const text = `Bay ${code}: ${worst.name}, ${worst.stock} ${word[health(worst)]}${here.length > 1 ? `, and ${here.length - 1} more` : ''}`;
                  return (
                    <Link key={i} to={here.length > 1 ? `/parts?q=${code}` : `/parts/${worst.id}`} aria-label={text} title={text}
                      className={`grid h-12 place-items-center rounded-lg no-underline transition-transform hover:-translate-y-0.5 ${cell[health(worst)]}`}>
                      <span className="nums text-center leading-none">
                        <b className="block text-base">{worst.stock}</b>
                        <span className="text-[10px] font-semibold">{code.slice(2)}</span>
                      </span>
                    </Link>
                  );
                })}
              </div>
            </div>
          ))}
        </div>
      </div>
      <ul className="mt-3 flex flex-wrap gap-4 text-xs text-mute">
        {([['bg-brand-soft', 'Healthy'], ['bg-amber', 'At or below reorder level'], ['bg-bad-soft ring-2 ring-inset ring-bad', 'Empty']] as const).map(([c, l]) => (
          <li key={l} className="flex items-center gap-1.5"><span aria-hidden="true" className={`size-3 rounded ${c}`} />{l}</li>
        ))}
      </ul>
    </>
  );
}

/** Stock against its reorder point; the notch marks the reorder level. */
export function Meter({ stock, reorderLevel }: { stock: number; reorderLevel: number }) {
  const max = Math.max(stock, reorderLevel * 2, 1);
  const state = health({ stock, reorderLevel });
  return (
    <span aria-hidden="true" className="relative block h-2 w-full overflow-hidden rounded-full bg-line">
      <span className={`block h-full rounded-full ${state === 'ok' ? 'bg-brand' : state === 'low' ? 'bg-amber' : 'bg-bad'}`}
        style={{ width: `${(stock / max) * 100}%` }} />
      <span className="absolute inset-y-0 w-0.5 bg-ink/50" style={{ left: `${(reorderLevel / max) * 100}%` }} />
    </span>
  );
}

/** Ranked horizontal bars with the value written beside each one. */
export function Ranked({ rows, format }: { rows: [string, number][]; format: (v: number) => string }) {
  const max = Math.max(1, ...rows.map(([, v]) => v));
  return (
    <ul className="space-y-3">
      {rows.map(([label, value]) => (
        <li key={label}>
          <div className="mb-1 flex justify-between gap-3 text-[13px]">
            <span className="font-medium">{label}</span>
            <span className="nums text-mute">{format(value)}</span>
          </div>
          <span aria-hidden="true" className="block h-2 rounded-r bg-brand" style={{ width: value ? `${Math.max(1.5, (value / max) * 100)}%` : 0 }} />
        </li>
      ))}
    </ul>
  );
}

/** One measure over the last 14 days, as columns; each column states its day and value on hover. */
export function Columns({ title, days, values, tone }: { title: string; days: string[]; values: number[]; tone: 'brand' | 'bad' }) {
  const max = Math.max(1, ...values);
  const total = values.reduce((a, b) => a + b, 0);
  return (
    <figure>
      <figcaption className="flex items-baseline justify-between gap-3">
        <span className="text-[13px] text-mute">{title}</span>
        <b className="nums text-xl">{total}</b>
      </figcaption>
      <div aria-hidden="true" className="mt-2 flex h-14 items-end gap-0.5 border-b border-edge">
        {values.map((v, i) => (
          <span key={days[i]} title={`${days[i]}: ${v}`} className="flex h-full flex-1 items-end">
            <span className={`w-full rounded-t ${tone === 'bad' ? 'bg-bad' : 'bg-brand'}`} style={{ height: v ? `${Math.max(6, (v / max) * 100)}%` : 0 }} />
          </span>
        ))}
      </div>
      <p className="sr-only">{days.map((d, i) => `${d}: ${values[i]}`).join('; ')}</p>
    </figure>
  );
}

/** The last 14 calendar days, filled with zero where nothing happened. */
export function lastDays(rows: { day: string; failed: number; denied: number; changes: number }[]) {
  const by = new Map(rows.map((r) => [r.day, r]));
  const days = Array.from({ length: 14 }, (_, i) => new Date(Date.now() - (13 - i) * 86_400_000).toISOString().slice(0, 10));
  const pick = (k: 'failed' | 'denied' | 'changes') => days.map((d) => by.get(d)?.[k] ?? 0);
  return { days, failed: pick('failed'), denied: pick('denied'), changes: pick('changes') };
}

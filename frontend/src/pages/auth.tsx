import { startAuthentication } from '@simplewebauthn/browser';
import { Fingerprint, MailWarning } from 'lucide-react';
import { ReactNode, useEffect, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { api } from '../api';
import { Mark } from '../logo';
import { rules } from '../rules';
import { Form, Input, PasswordField, Status, useAction } from '../ui';

const SITE_KEY = import.meta.env.VITE_RECAPTCHA_SITE_KEY as string | undefined;

type Challenge = { salt: string; expires: number; bits: number; signature: string; minSubmitMs?: number };
const CAPTCHA_TTL_MS = 10 * 60_000;

/** The built-in check: find a number whose hash with the server's salt starts with enough zero bits, respecting minSubmitMs. */
async function solveChallenge(pending?: Promise<Challenge> | null) {
  const c = pending ? await pending : await api.get<Challenge>('auth/challenge');
  const issuedAt = c.expires - CAPTCHA_TTL_MS;
  const remain = (c.minSubmitMs ?? 2000) - (Date.now() - issuedAt);
  if (remain > 0) await new Promise((r) => setTimeout(r, remain));
  const text = new TextEncoder();
  for (let start = 0; ; start += 256) {
    const hashes = await Promise.all(
      Array.from({ length: 256 }, (_, i) => crypto.subtle.digest('SHA-256', text.encode(`${c.salt}:${start + i}`))),
    );
    const hit = hashes.findIndex((h) => new DataView(h).getUint32(0) >>> (32 - c.bits) === 0);
    if (hit >= 0) return `${c.salt}.${c.expires}.${c.signature}.${start + hit}`;
  }
}

async function captcha(action: string, pending?: Promise<Challenge> | null): Promise<string> {
  if (!SITE_KEY) return solveChallenge(pending);
  const w = window as any;
  if (!w.grecaptcha) {
    await new Promise((resolve, reject) => {
      const s = document.createElement('script');
      s.src = `https://www.google.com/recaptcha/api.js?render=${encodeURIComponent(SITE_KEY)}`;
      s.onload = resolve;
      s.onerror = reject;
      document.head.append(s);
    });
  }
  await new Promise<void>((r) => w.grecaptcha.ready(r));
  return w.grecaptcha.execute(SITE_KEY, { action });
}

/** A wall of bins, a few of them flagged: the thing this system watches over. */
function Shelving() {
  const flagged: Record<number, [string, string]> = { 3: ['A-03', '6'], 9: ['B-04', '48'], 14: ['C-03', '0'], 22: ['D-05', '64'] };
  return (
    <div aria-hidden="true" className="grid grid-cols-6 gap-x-2.5">
      {Array.from({ length: 24 }, (_, i) => (
        <div key={i} className="border-b-[3px] border-white/20 pt-2.5 pb-2">
          <div
            className={`grid h-14 place-items-center rounded-lg ${flagged[i] ? (flagged[i][1] === '0' ? 'bg-[#ff6b7d] text-[#2b0309]' : i === 3 ? 'bg-amber text-[#241800]' : 'bg-white/90 text-navy') : 'bg-white/7'}`}
          >
            {flagged[i] && (
              <span className="nums text-center leading-none">
                <b className="block text-lg">{flagged[i][1]}</b>
                <span className="text-[10px] font-bold">{flagged[i][0]}</span>
              </span>
            )}
          </div>
        </div>
      ))}
    </div>
  );
}

function Gate({ title, intro, children }: { title: string; intro?: string; children: ReactNode }) {
  useEffect(() => {
    document.title = `${title} | GuardedParts`;
  }, [title]);
  return (
    <div className="grid min-h-dvh lg:grid-cols-[1.05fr_1fr]">
      <aside
        aria-label="About GuardedParts"
        className="relative hidden flex-col justify-between overflow-hidden bg-navy p-12 text-white lg:flex xl:p-16"
      >
        <div className="flex items-center gap-3">
          <Mark />
          <span className="text-lg font-semibold tracking-tight">GuardedParts</span>
        </div>
        <div className="max-w-lg">
          <Shelving />
          <p className="mt-10 text-[2.35rem] leading-[1.1] font-semibold tracking-tight">
            Know where every spare part is, and who moved it.
          </p>
          <p className="mt-4 max-w-md text-[15px] text-[#b9c2e6]">
            Two-step sign-in, access by job role, and a stock record nobody can quietly rewrite.
          </p>
        </div>
        <p className="text-xs text-[#9aa4cc]">Authorised users only. Activity is recorded.</p>
      </aside>
      <main className="flex items-center justify-center p-5 sm:p-10">
        <div className="w-full max-w-[400px]">
          <div className="mb-8 flex items-center gap-3 lg:hidden">
            <Mark />
            <span className="text-lg font-semibold tracking-tight">GuardedParts</span>
          </div>
          <h1 className="!text-3xl">{title}</h1>
          {intro && <p className="mt-2 text-mute">{intro}</p>}
          <div className="mt-6">{children}</div>
        </div>
      </main>
    </div>
  );
}

const textLink = 'font-semibold text-brand no-underline hover:underline underline-offset-4';

export function SignIn({ notice }: { notice?: string }) {
  const go = useNavigate();
  return (
    <Gate title="Sign in" intro="Welcome back to the store.">
      <Status done={notice} />
      <Form
        fields={[{ name: 'username', label: 'Username', autoComplete: 'username' }]}
        submit="Continue"
        reset={false}
        wide
        onSubmit={async (v) => {
          const r = await api.post('auth/login', v);
          go(r.next === 'code' ? '/code' : '/enroll');
        }}
      >
        <PasswordField label="Password" name="password" autoComplete="current-password" />
      </Form>
      <p className="mt-6 flex flex-wrap justify-between gap-4">
        <Link className={textLink} to="/forgot">
          Forgot your password?
        </Link>
        <Link className={textLink} to="/register">
          Create an account
        </Link>
      </p>
    </Gate>
  );
}

export function Code({ onDone }: { onDone: () => Promise<void> }) {
  const passkey = useAction();
  return (
    <Gate title="Enter your code" intro="Type the 6 digits from your authenticator app, or one of your backup codes.">
      <Form
        fields={[{ name: 'code', label: 'Code', autoComplete: 'one-time-code', code: true, ...rules.anyCode }]}
        submit="Sign in"
        wide
        onSubmit={async (v) => {
          await api.post('auth/mfa/verify', v);
          await onDone();
        }}
      />
      <Status error={passkey.error} />
      <button
        className="btn-alt mt-3 w-full !py-3"
        disabled={passkey.busy}
        onClick={() =>
          passkey.run(async () => {
            const optionsJSON = await api.post('auth/passkey/options');
            await api.post('auth/passkey/verify', await startAuthentication({ optionsJSON }));
            await onDone();
          })
        }
      >
        <Fingerprint aria-hidden="true" className="size-4" />
        Use fingerprint or face
      </button>
      <p className="mt-6 text-center">
        <Link className={textLink} to="/lost">
          I lost my phone and backup codes
        </Link>
      </p>
    </Gate>
  );
}

const CodeList = ({ codes }: { codes: string[] }) => (
  <ul className="nums mb-5 grid grid-cols-2 gap-2 text-base font-semibold">
    {codes.map((c) => (
      <li key={c} className="rounded-lg border border-line bg-surface px-3 py-2 text-center tracking-wider">
        {c}
      </li>
    ))}
  </ul>
);

export function Enroll({ onDone }: { onDone: () => Promise<void> }) {
  const [setup, setSetup] = useState<{ qr: string; secret: string }>();
  const [codes, setCodes] = useState<string[]>();
  const { error, run } = useAction();
  const started = useRef(false);
  useEffect(() => {
    if (started.current) return;
    started.current = true;
    void run(async () => setSetup(await api.post('auth/mfa/setup')));
  }, [run]);

  if (codes)
    return (
      <Gate title="Save your backup codes" intro="Each code signs you in once if you lose your phone. They are shown only now.">
        <CodeList codes={codes} />
        <button className="btn w-full !py-3" onClick={() => void onDone()}>
          I have saved them
        </button>
      </Gate>
    );
  return (
    <Gate title="Set up two-step sign-in" intro="Scan this with Google Authenticator or a similar app, then enter the code it shows.">
      <Status error={error} />
      {setup && (
        <div className="card mb-5 flex flex-wrap items-center gap-4 p-4">
          <img src={setup.qr} alt="QR code for your authenticator app" className="size-36 rounded-lg bg-white p-1" />
          <p className="min-w-40 flex-1 text-xs break-all text-mute">Cannot scan? Enter this key: {setup.secret}</p>
        </div>
      )}
      <Form
        fields={[{ name: 'code', label: '6-digit code', autoComplete: 'one-time-code', code: true, ...rules.otp }]}
        submit="Turn on two-step sign-in"
        wide
        onSubmit={async (v) => setCodes((await api.post('auth/mfa/verify', v)).backupCodes)}
      />
    </Gate>
  );
}

function Message({
  title,
  intro,
  fields,
  path,
  submit,
  extra,
  children,
  body,
}: {
  title: string;
  intro: string;
  path: string;
  submit: string;
  children?: ReactNode;
  fields: Input[];
  extra?: () => Promise<Record<string, unknown>>;
  body?: Record<string, unknown>;
}) {
  const [message, setMessage] = useState('');
  return (
    <Gate title={title} intro={intro}>
      {message ? (
        <Status done={message} />
      ) : (
        <Form
          fields={fields}
          submit={submit}
          reset={false}
          wide
          onSubmit={async (v) => {
            if (!v.code) delete v.code;
            setMessage((await api.post(path, { ...v, ...body, ...(await extra?.()) })).message);
          }}
        >
          {children}
        </Form>
      )}
      <p className="mt-6 text-center">
        <Link className={textLink} to="/">
          Back to sign in
        </Link>
      </p>
    </Gate>
  );
}

export function Register() {
  const preChallenge = useRef<Promise<Challenge> | null>(null);
  useEffect(() => {
    if (!SITE_KEY) preChallenge.current = api.get<Challenge>('auth/challenge');
  }, []);
  return (
    <Message
      title="Create an account"
      intro="New accounts start with the Technician role."
      path="auth/register"
      submit="Create account"
      fields={[
        { name: 'fullName', label: 'Full name', autoComplete: 'name', ...rules.fullName },
        {
          name: 'username',
          label: 'Username',
          autoComplete: 'username',
          hint: 'Lower case letters, digits, dots or dashes.',
          ...rules.username,
        },
        { name: 'email', label: 'Email', type: 'email', autoComplete: 'email', ...rules.email },
      ]}
      extra={async () => {
        const pending = preChallenge.current;
        preChallenge.current = null;
        return { captcha: await captcha('register', pending) };
      }}
    >
      <div aria-hidden="true" className="absolute -left-[9999px] h-0 w-0 overflow-hidden">
        <label>
          Website
          <input type="text" name="website" tabIndex={-1} autoComplete="off" defaultValue="" />
        </label>
      </div>
      <PasswordField label="Password" name="password" meter autoComplete="new-password" />
      {!SITE_KEY && (
        <p className="mt-2 text-xs text-mute">
          Anti-bot fallback active (proof-of-work + honeypot + rate limits). This raises automated cost but does not prove human presence;
          set RECAPTCHA_SITE_KEY and RECAPTCHA_SECRET for production.
        </p>
      )}
    </Message>
  );
}

export const Forgot = () => (
  <Message
    title="Reset your password"
    intro="We send a one-time link to your confirmed email."
    path="auth/password/forgot"
    submit="Send link"
    fields={[{ name: 'email', label: 'Email', type: 'email', autoComplete: 'email', ...rules.email }]}
  />
);

export const Lost = () => (
  <Message
    title="Recover two-step sign-in"
    intro="Confirm your password and we email you a reset link."
    path="auth/mfa/recover"
    submit="Send link"
    fields={[{ name: 'username', label: 'Username', autoComplete: 'username' }]}
  >
    <PasswordField label="Password" name="password" autoComplete="current-password" />
  </Message>
);

const useFragment = () => useState(() => window.location.hash.slice(1))[0];

export function Reset() {
  const token = useFragment();
  return (
    <Message
      title="Choose a new password"
      intro="All your signed-in devices will be signed out."
      path="auth/password/reset"
      submit="Change password"
      body={{ token }}
      fields={[
        {
          name: 'code',
          label: 'Authenticator or backup code',
          optional: true,
          autoComplete: 'one-time-code',
          hint: 'Required if two-step sign-in is on.',
        },
      ]}
    >
      <PasswordField label="New password" name="password" meter autoComplete="new-password" />
    </Message>
  );
}

export function Verify() {
  const token = useFragment();
  return (
    <Message
      title="Confirm your email"
      intro="Press the button to activate your account."
      path="auth/verify-email"
      submit="Confirm email"
      body={{ token }}
      fields={[]}
    />
  );
}

export function MfaReset() {
  const token = useFragment();
  return (
    <Message
      title="Remove two-step sign-in"
      intro="You will set it up again at your next sign-in."
      path="auth/mfa/reset"
      submit="Remove it"
      body={{ token }}
      fields={[]}
    />
  );
}

export function Caught() {
  const token = useFragment();
  useEffect(() => {
    if (token) void api.post('auth/phish-click', { token }).catch(() => {});
  }, [token]);
  return (
    <Gate title="This was a practice phishing email">
      <MailWarning aria-hidden="true" className="mb-4 size-10 text-warn" />
      <p className="mb-3">Nothing happened to your account. A real attacker would now be asking for your password.</p>
      <ul className="mb-3 list-disc pl-5 text-mute">
        <li>It rushed you with a threat and a deadline.</li>
        <li>It came from a generic “IT Support Team”.</li>
        <li>It asked you to confirm a password through a link.</li>
      </ul>
      <p>Next time, do not click. Report it to the Security Auditor.</p>
    </Gate>
  );
}

class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
    public code?: string,
  ) {
    super(message);
  }
}

type Hooks = { stepUp: () => Promise<boolean>; signedOut: (message?: string) => void };
let hooks: Hooks = { stepUp: async () => false, signedOut: () => {} };
export const setHooks = (h: Hooks) => (hooks = h);
export let lastRequestAt = Date.now();

const csrf = () => document.cookie.match(/(?:^|; )__Host-csrf=([^;]+)/)?.[1] ?? '';

function send(method: string, path: string, body?: unknown) {
  const form = body instanceof FormData;
  return fetch(`/api/${path}`, {
    method,
    credentials: 'same-origin',
    headers: { 'X-CSRF-Token': csrf(), ...(body && !form ? { 'Content-Type': 'application/json' } : {}) },
    body: form ? body : body ? JSON.stringify(body) : undefined,
  }).catch(() => {
    // The browser's own message ("Failed to fetch") tells the person nothing.
    throw new ApiError(0, 'Cannot reach the server. Wait a few seconds and try again.');
  });
}

/** Refresh tokens rotate, so only one tab may refresh at a time. */
const refresh = (retry: () => Promise<Response>) =>
  navigator.locks.request('gp-refresh', async () => {
    const again = await retry(); // another tab may already have refreshed
    if (again.status !== 401) return again;
    const r = await fetch('/api/auth/refresh', { method: 'POST', credentials: 'same-origin' });
    return r.ok ? retry() : again;
  });

async function request(method: string, path: string, body?: unknown): Promise<Response> {
  const go = () => send(method, path, body);
  let res = await go();
  const peek = async () =>
    res.ok
      ? {}
      : await res
          .clone()
          .json()
          .catch(() => ({}));
  let info = await peek();
  if (res.status === 401 && (!info.code || info.code === 'REFRESH') && path !== 'auth/login') {
    res = await refresh(go);
    info = await peek();
  }
  if (res.status === 403 && info.code === 'STEP_UP' && (await hooks.stepUp())) {
    res = await go();
    info = await peek();
  }
  if (res.ok) {
    lastRequestAt = Date.now();
    return res;
  }
  if (res.status === 401 && info.code !== 'BAD_CODE' && path !== 'auth/login')
    hooks.signedOut(info.code === 'IDLE' ? info.message : undefined);
  throw new ApiError(res.status, info.message ?? 'The server could not be reached. Try again.', info.code);
}

export const api = {
  get: <T = any>(path: string) => request('GET', path).then((r) => r.json() as Promise<T>),
  post: <T = any>(path: string, body?: unknown) => request('POST', path, body ?? {}).then((r) => r.json() as Promise<T>),
  put: <T = any>(path: string, body: unknown) => request('PUT', path, body).then((r) => r.json() as Promise<T>),
  del: (path: string) => request('DELETE', path),
  async download(path: string, name: string) {
    const url = URL.createObjectURL(await (await request('GET', path)).blob());
    const a = Object.assign(document.createElement('a'), { href: url, download: name });
    a.click();
    URL.revokeObjectURL(url);
  },
};

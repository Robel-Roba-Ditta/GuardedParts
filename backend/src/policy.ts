import { createHash } from 'node:crypto';
import type { Role } from '@prisma/client';

/** Least privilege: each permission lists exactly the roles that need it. */
export const PERMISSIONS = {
  'parts.read': ['TECHNICIAN', 'STOREKEEPER', 'MANAGER'],
  'parts.write': ['MANAGER'],
  'stock.move': ['STOREKEEPER'],
  'adjustment.request': ['STOREKEEPER'],
  'adjustment.decide': ['MANAGER'],
  'requests.read': ['TECHNICIAN', 'STOREKEEPER', 'MANAGER'],
  'adjustments.read': ['STOREKEEPER', 'MANAGER'],
  'request.create': ['TECHNICIAN'],
  'request.decide': ['MANAGER'],
  'request.issue': ['STOREKEEPER'],
  'reports.read': ['MANAGER'],
  'users.read': ['ADMIN', 'AUDITOR'],
  'users.manage': ['ADMIN'],
  'role.decide': ['ADMIN', 'AUDITOR'],
  'role.review': ['AUDITOR'],
  'logs.read': ['AUDITOR'],
  'alerts.manage': ['AUDITOR', 'ADMIN'],
  'backups.manage': ['ADMIN'],
} as const satisfies Record<string, readonly Role[]>;

export type Permission = keyof typeof PERMISSIONS;

export const can = (role: Role, p: Permission) => (PERMISSIONS[p] as readonly Role[]).includes(role);
export const permissionsOf = (role: Role) => (Object.keys(PERMISSIONS) as Permission[]).filter((p) => can(role, p));

export const PRIVILEGED: Role[] = ['MANAGER', 'ADMIN', 'AUDITOR'];

/**
 * Separation of duties: nobody decides a request they filed or benefit from, and
 * privileged roles are approved by the Security Auditor only.
 */
export function roleDecisionError(
  decider: { id: number; role: Role },
  req: { userId: number; requesterId: number; fromRole: Role; toRole: Role },
): string | null {
  if (decider.id === req.requesterId || decider.id === req.userId)
    return 'You cannot decide a role change that you requested or that affects you.';
  if (!can(decider.role, 'role.decide')) return 'Your role cannot decide role changes.';
  const privileged = PRIVILEGED.includes(req.toRole) || PRIVILEGED.includes(req.fromRole);
  if (privileged && decider.role !== 'AUDITOR') return 'Only a Security Auditor can approve a privileged role change.';
  return null;
}

const COMMON_PASSWORDS = [
  'password',
  'qwerty',
  '123456',
  'letmein',
  'welcome',
  'admin',
  'iloveyou',
  'guardedparts',
  'ethiopia',
  'monkey',
  'dragon',
];

export function passwordProblems(pw: string, context: string[] = []): string[] {
  const problems: string[] = [];
  if (pw.length < 12) problems.push('Use at least 12 characters.');
  if (pw.length > 128) problems.push('Use at most 128 characters.');
  if (!/[a-z]/.test(pw) || !/[A-Z]/.test(pw)) problems.push('Mix upper and lower case letters.');
  if (!/\d/.test(pw)) problems.push('Add a number.');
  if (!/[^A-Za-z0-9]/.test(pw)) problems.push('Add a symbol.');
  const low = pw.toLowerCase();
  if (COMMON_PASSWORDS.some((w) => low.includes(w))) problems.push('Avoid common words such as "password".');
  if (context.some((c) => c.length >= 4 && low.includes(c.toLowerCase()))) problems.push('Do not include your name, username or email.');
  return problems;
}

/** Self-hosted CAPTCHA: a registration must show it spent computing time on a challenge from this server. */
export const CAPTCHA_BITS = 16;
export const solves = (salt: string, nonce: string, bits = CAPTCHA_BITS) =>
  createHash('sha256').update(`${salt}:${nonce}`).digest().readUInt32BE(0) >>> (32 - bits) === 0;

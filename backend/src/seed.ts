/** Creates demo accounts and parts. Demo password comes from the environment; nothing is hard coded. */
import { Audit, Db, Mailer } from './core';
import { hashPassword } from './auth';
import { SEALED, hmac, sealEmail, sealName, sealSecret } from './crypto';
import { passwordProblems } from './policy';
import { move } from './stock';

async function main() {
  const password = process.env.SEED_PASSWORD ?? '';
  if (passwordProblems(password).length) throw new Error('Set SEED_PASSWORD to a strong password');
  const pw2 = process.env.SEED_AUDITOR2_PASSWORD || password;
  if (passwordProblems(pw2).length) throw new Error('Set SEED_AUDITOR2_PASSWORD to a strong password');
  const db = new Db();
  // Accounts stored before names and addresses were encrypted. Safe to run on every start.
  for (const u of await db.user.findMany({ where: { NOT: [{ email: { startsWith: SEALED } }, { email: { endsWith: '@invalid' } }] } }))
    await db.user.update({ where: { id: u.id }, data: { email: sealEmail(u.email), fullName: sealName(u.fullName) } });
  // Migrate any pre-hardening Session rows so restricted CSRF/challenge secrets and userAgent are sealed at rest.
  for (const s of await db.session.findMany({
    where: {
      OR: [
        { NOT: { csrf: { startsWith: SEALED } } },
        { NOT: { userAgent: { startsWith: SEALED } } },
        { AND: [{ challenge: { not: null } }, { NOT: { challenge: { startsWith: SEALED } } }] },
      ],
    },
  })) {
    await db.session.update({
      where: { id: s.id },
      data: {
        csrf: s.csrf.startsWith(SEALED) ? s.csrf : sealSecret(s.csrf),
        userAgent: s.userAgent.startsWith(SEALED) ? s.userAgent : sealName(s.userAgent),
        challenge: s.challenge && !s.challenge.startsWith(SEALED) ? sealSecret(s.challenge) : s.challenge,
      },
    });
  }
  if (await db.user.count()) {
    const existingA2 = await db.user.findUnique({ where: { username: 'rahel.auditor' } });
    const retiredA2 = await db.retiredName.findUnique({ where: { hash: hmac('rahel.auditor') } });
    if (!existingA2 && !retiredA2) {
      await db.user.create({
        data: {
          username: 'rahel.auditor',
          fullName: sealName('Rahel Tsegaye'),
          role: 'AUDITOR',
          email: sealEmail('rahel.auditor@guardedparts.local'),
          passwordHash: await hashPassword(pw2),
          emailVerified: true,
        },
      });
      await new Audit(db, new Mailer()).record({ category: 'system', action: 'database.seeded.auditor2' });
      console.log('Seeded second auditor account (rahel.auditor).');
    } else {
      console.log('Database already has users; nothing to seed.');
    }
    return db.$disconnect();
  }
  const people = [
    ['abel.admin', 'Abel Tesfaye', 'ADMIN', password],
    ['sara.auditor', 'Sara Mekonnen', 'AUDITOR', password],
    ['rahel.auditor', 'Rahel Tsegaye', 'AUDITOR', pw2],
    ['hana.manager', 'Hana Bekele', 'MANAGER', password],
    ['dawit.store', 'Dawit Girma', 'STOREKEEPER', password],
    ['samuel.tech', 'Samuel Tadesse', 'TECHNICIAN', password],
  ] as const;
  for (const [username, fullName, role, pw] of people)
    // hashed per account so each one gets its own salt
    await db.user.create({
      data: {
        username,
        fullName: sealName(fullName),
        role,
        email: sealEmail(`${username}@guardedparts.local`),
        passwordHash: await hashPassword(pw),
        emailVerified: true,
      },
    });

  const keeper = await db.user.findUniqueOrThrow({ where: { username: 'dawit.store' } });
  const parts = [
    ['BRG-6204', 'Ball bearing 6204', 'Bearings', 'piece', 220, 'A-03-2', 10, 3, 'Nile Industrial Supply'],
    ['BLT-A42', 'V-belt A42', 'Belts', 'piece', 340, 'A-05-1', 5, 12, 'Nile Industrial Supply'],
    ['FLT-0912', 'Oil filter', 'Filters', 'piece', 480, 'B-02-3', 15, 48, 'Awash Auto Parts'],
    ['SEAL-HK50', 'Hydraulic seal kit 50 mm', 'Seals', 'kit', 1250, 'C-01-4', 4, 0, 'Abay Hydraulics'],
    ['FUS-32A', 'Fuse 32 A', 'Electrical', 'piece', 45, 'D-04-1', 20, 64, 'Awash Auto Parts'],
  ] as const;
  for (const [partNumber, name, category, unit, price, location, reorderLevel, stock, supplier] of parts) {
    const s = await db.supplier.upsert({ where: { name: supplier }, create: { name: supplier }, update: {} });
    const p = await db.part.create({ data: { partNumber, name, category, unit, price, location, reorderLevel, supplierId: s.id } });
    if (stock) await db.locked(1002, (tx) => move(tx, keeper, p.id, 'RECEIVE', stock, 'Opening stock', 'OPENING'));
  }
  await new Audit(db, new Mailer()).record({ category: 'system', action: 'database.seeded' });
  await db.$disconnect();
  console.log('Seeded demo accounts and parts.');
}

void main();

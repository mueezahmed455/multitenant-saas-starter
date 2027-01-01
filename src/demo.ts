import { TenantAccessError, TenantScopedStore, type TenantContext } from './store.ts';

function attempt(label: string, fn: () => unknown): void {
  try {
    const result = fn();
    console.log(`[${result === null ? 'EMPTY' : 'ALLOW'}] ${label}:`, result);
  } catch (err) {
    if (err instanceof TenantAccessError) {
      console.log(`[DENY:${err.code}] ${label}: ${err.message}`);
      return;
    }
    throw err;
  }
}

const store = new TenantScopedStore();

const tenantA = '11111111-1111-4111-8111-111111111111';
const tenantB = '22222222-2222-4222-8222-222222222222';

const ownerA = store.provisionTenant(tenantA, 'alice');
const ownerB = store.provisionTenant(tenantB, 'bob');

store.assignRole(ownerA, 'amy', 'admin');
const adminA: TenantContext = { tenantId: tenantA, userId: 'amy', role: 'admin' };

const docB = store.create(ownerB, { title: 'Tenant B Board Deck', data: { revenue: 420000 } });
store.create(ownerA, { title: 'Tenant A Roadmap', data: { quarter: 'Q1' } });

attempt('Tenant A reads Tenant B record by ID', () => store.get(ownerA, docB.id));
attempt('Tenant A lists own records', () => store.list(ownerA).map((r) => r.title));
attempt('Tenant A updates Tenant B record', () => store.update(ownerA, docB.id, { title: 'Hijacked' }));
attempt('Tenant A deletes Tenant B record', () => store.remove(ownerA, docB.id));
attempt('Admin A escalates self to owner', () => store.assignRole(adminA, 'amy', 'owner'));
attempt('Admin A removes owner A', () => store.removeMember(adminA, 'alice'));
attempt('Missing tenantId fails closed', () => store.list({ tenantId: '', userId: 'anon', role: 'owner' }));

const deniedA = store.getAuditLog(ownerA).filter((e) => e.outcome === 'denied');
console.log(`\nTenant A audit log captured ${deniedA.length} denied events:`);
for (const entry of deniedA) {
  console.log(`  #${entry.seq} ${entry.actorId} (${entry.actorRole}) -> ${entry.action} [${entry.reason}]`);
}

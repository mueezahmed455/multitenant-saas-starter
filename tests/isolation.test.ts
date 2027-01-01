import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { canAssignRole, canRemoveMember, hasPermission, isValidRole, type Role } from '../src/rbac.ts';
import { TenantAccessError, TenantScopedStore, type TenantContext } from '../src/store.ts';

function fixture() {
  const store = new TenantScopedStore();
  const tenantA = '11111111-1111-4111-8111-111111111111';
  const tenantB = '22222222-2222-4222-8222-222222222222';
  const ownerA = store.provisionTenant(tenantA, 'alice');
  const ownerB = store.provisionTenant(tenantB, 'bob');

  store.assignRole(ownerA, 'amy', 'admin');
  store.assignRole(ownerA, 'mike', 'member');
  store.assignRole(ownerA, 'vera', 'viewer');

  const adminA: TenantContext = { tenantId: tenantA, userId: 'amy', role: 'admin' };
  const memberA: TenantContext = { tenantId: tenantA, userId: 'mike', role: 'member' };
  const viewerA: TenantContext = { tenantId: tenantA, userId: 'vera', role: 'viewer' };

  const docA = store.create(ownerA, { title: 'A-Secret', data: { secret: 'alpha' } });
  const docB = store.create(ownerB, { title: 'B-Secret', data: { secret: 'beta' } });

  return { store, tenantA, tenantB, ownerA, ownerB, adminA, memberA, viewerA, docA, docB };
}

function assertAccessError(fn: () => unknown, expectedCode: TenantAccessError['code']): void {
  assert.throws(fn, (err: unknown) => {
    assert.ok(err instanceof TenantAccessError);
    assert.equal(err.code, expectedCode);
    return true;
  });
}

describe('cross-tenant isolation matrix', () => {
  it('blocks Tenant A from reading, listing, updating, or deleting Tenant B records', () => {
    const { store, ownerA, ownerB, docA, docB } = fixture();

    assert.equal(store.get(ownerA, docB.id), null);
    assert.deepEqual(
      store.list(ownerA).map((r) => r.id),
      [docA.id],
    );
    assertAccessError(() => store.update(ownerA, docB.id, { title: 'Tampered' }), 'NOT_FOUND');
    assertAccessError(() => store.remove(ownerA, docB.id), 'NOT_FOUND');

    // Confirm Tenant B record is completely untouched.
    const stillB = store.get(ownerB, docB.id);
    assert.equal(stillB?.title, 'B-Secret');
    assert.deepEqual(stillB?.data, { secret: 'beta' });
  });

  it('prevents cross-tenant existence oracle (same null/error for foreign vs nonexistent ID)', () => {
    const { store, ownerA, docB } = fixture();
    const unknownId = '99999999-9999-4999-8999-999999999999';

    assert.equal(store.get(ownerA, docB.id), store.get(ownerA, unknownId));
    assertAccessError(() => store.update(ownerA, docB.id, { title: 'x' }), 'NOT_FOUND');
    assertAccessError(() => store.update(ownerA, unknownId, { title: 'x' }), 'NOT_FOUND');
    assertAccessError(() => store.remove(ownerA, docB.id), 'NOT_FOUND');
    assertAccessError(() => store.remove(ownerA, unknownId), 'NOT_FOUND');
  });

  it('isolates member rosters and audit logs per tenant', () => {
    const { store, ownerA, ownerB } = fixture();

    const membersA = store.listMembers(ownerA).map((m) => m.userId);
    const membersB = store.listMembers(ownerB).map((m) => m.userId);
    assert.ok(!membersA.includes('bob'));
    assert.deepEqual(membersB, ['bob']);

    assert.ok(store.getAuditLog(ownerA).every((e) => e.tenantId === ownerA.tenantId));
    assert.ok(store.getAuditLog(ownerB).every((e) => e.tenantId === ownerB.tenantId));
    assertAccessError(() => store.removeMember(ownerA, 'bob'), 'NOT_FOUND');
  });

  it('fails closed on missing or invalid TenantContext', () => {
    const { store, docA } = fixture();

    for (const badTenantId of ['', '   ', undefined as unknown as string]) {
      const ctx = { tenantId: badTenantId, userId: 'u1', role: 'owner' as Role };
      assertAccessError(() => store.list(ctx), 'INVALID_CONTEXT');
      assertAccessError(() => store.get(ctx, docA.id), 'INVALID_CONTEXT');
      assertAccessError(() => store.create(ctx, { title: 'nope' }), 'INVALID_CONTEXT');
      assertAccessError(() => store.update(ctx, docA.id, { title: 'nope' }), 'INVALID_CONTEXT');
      assertAccessError(() => store.remove(ctx, docA.id), 'INVALID_CONTEXT');
    }

    assertAccessError(
      () => store.list({ tenantId: 't1', userId: ' ', role: 'owner' }),
      'INVALID_CONTEXT',
    );
    assertAccessError(
      () => store.list({ tenantId: 't1', userId: 'u1', role: 'superadmin' as Role }),
      'FORBIDDEN',
    );
  });
});

describe('RBAC matrix and privilege-escalation defenses', () => {
  it('denies unknown roles, prototype keys, and unknown permissions by default', () => {
    for (const bad of ['superadmin', '__proto__', 'constructor', 'toString', '', null, undefined]) {
      assert.equal(isValidRole(bad), false);
      assert.equal(hasPermission(bad, 'resource:read'), false);
    }
    assert.equal(hasPermission('owner', 'resource:nuke'), false);
    assert.equal(hasPermission('viewer', 'resource:create'), false);
    assert.equal(hasPermission('member', 'resource:delete'), false);
    assert.equal(hasPermission('member', 'audit:read'), false);
    assert.equal(hasPermission('admin', 'tenant:delete'), false);
    assert.equal(hasPermission('owner', 'tenant:delete'), true);
  });

  it('blocks privilege escalation: admin cannot assign, demote, or remove owner', () => {
    const { store, ownerA, adminA, memberA, viewerA } = fixture();

    assert.equal(canAssignRole('admin', null, 'owner').allowed, false);
    assert.equal(canAssignRole('admin', 'owner', 'admin').allowed, false);
    assert.equal(canRemoveMember('admin', 'owner').allowed, false);

    assertAccessError(() => store.assignRole(adminA, 'new-owner', 'owner'), 'PRIVILEGE_ESCALATION');
    assertAccessError(() => store.assignRole(adminA, 'amy', 'owner'), 'PRIVILEGE_ESCALATION');
    assertAccessError(() => store.assignRole(adminA, 'alice', 'viewer'), 'PRIVILEGE_ESCALATION');
    assertAccessError(() => store.removeMember(adminA, 'alice'), 'PRIVILEGE_ESCALATION');

    assertAccessError(() => store.assignRole(memberA, 'vera', 'admin'), 'FORBIDDEN');
    assertAccessError(() => store.assignRole(viewerA, 'vera', 'member'), 'FORBIDDEN');

    // Last owner cannot be removed or demoted even by an owner.
    assertAccessError(() => store.assignRole(ownerA, 'alice', 'admin'), 'LAST_OWNER');
    assertAccessError(() => store.removeMember(ownerA, 'alice'), 'LAST_OWNER');
  });

  it('enforces read/write boundaries per role', () => {
    const { store, viewerA, memberA, adminA, docA } = fixture();

    assert.equal(store.get(viewerA, docA.id)?.id, docA.id);
    assertAccessError(() => store.create(viewerA, { title: 'fail' }), 'FORBIDDEN');
    assertAccessError(() => store.update(viewerA, docA.id, { title: 'fail' }), 'FORBIDDEN');
    assertAccessError(() => store.remove(viewerA, docA.id), 'FORBIDDEN');
    assertAccessError(() => store.getAuditLog(viewerA), 'FORBIDDEN');

    const created = store.create(memberA, { title: 'member-doc' });
    assert.equal(store.update(memberA, created.id, { title: 'member-doc-v2' }).title, 'member-doc-v2');
    assertAccessError(() => store.remove(memberA, created.id), 'FORBIDDEN');

    store.remove(adminA, created.id);
    assert.equal(store.get(adminA, created.id), null);
  });
});

describe('immutable audit log and snapshot isolation', () => {
  it('captures denials and rejects mutation of audit log or returned records', () => {
    const { store, ownerA, adminA, docA, docB } = fixture();

    store.get(ownerA, docB.id);
    assertAccessError(() => store.update(ownerA, docB.id, { title: 'x' }), 'NOT_FOUND');
    assertAccessError(() => store.assignRole(adminA, 'amy', 'owner'), 'PRIVILEGE_ESCALATION');

    const log = store.getAuditLog(ownerA);
    const reasons = log.filter((e) => e.outcome === 'denied').map((e) => e.reason);
    assert.ok(reasons.includes('not_found_in_tenant'));
    assert.ok(reasons.includes('privilege_escalation:only_owner_can_manage_owner'));

    assert.ok(Object.isFrozen(log));
    assert.ok(Object.isFrozen(log[0]));
    assert.throws(() => {
      (log as unknown as unknown[]).push({});
    }, TypeError);

    const readDoc = store.get(ownerA, docA.id);
    assert.ok(readDoc && Object.isFrozen(readDoc) && Object.isFrozen(readDoc.data));
  });
});

describe('companion PostgreSQL RLS migration invariants', () => {
  it('enables and forces RLS keyed on app.tenant_id with composite FKs and append-only trigger', () => {
    const sql = readFileSync(resolve(import.meta.dirname, '..', 'sql', '001_rls.sql'), 'utf8');

    for (const table of ['tenants', 'memberships', 'resources', 'resource_comments', 'audit_logs']) {
      assert.match(sql, new RegExp(`ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY;`));
      assert.match(sql, new RegExp(`ALTER TABLE ${table} FORCE ROW LEVEL SECURITY;`));
    }
    assert.match(sql, /current_setting\('app\.tenant_id',\s*true\)\s*,\s*''\)::uuid/);
    assert.match(sql, /FOREIGN KEY \(tenant_id, created_by\)\s+REFERENCES memberships\(tenant_id, user_id\)/);
    assert.match(sql, /FOREIGN KEY \(tenant_id, resource_id\)\s+REFERENCES resources\(tenant_id, id\)/);
    assert.match(sql, /BEFORE UPDATE OR DELETE ON audit_logs/);
    assert.match(sql, /BEFORE TRUNCATE ON audit_logs/);
  });
});

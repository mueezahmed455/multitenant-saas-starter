import { randomUUID } from 'node:crypto';
import {
  canAssignRole,
  canRemoveMember,
  hasPermission,
  isValidRole,
  type Permission,
  type Role,
} from './rbac.ts';

export type AccessErrorCode =
  | 'INVALID_CONTEXT'
  | 'FORBIDDEN'
  | 'NOT_FOUND'
  | 'PRIVILEGE_ESCALATION'
  | 'LAST_OWNER';

export class TenantAccessError extends Error {
  readonly code: AccessErrorCode;

  constructor(code: AccessErrorCode, message: string) {
    super(message);
    this.name = 'TenantAccessError';
    this.code = code;
  }
}

export interface TenantContext {
  readonly tenantId: string;
  readonly userId: string;
  readonly role: Role;
}

export interface RecordInput {
  readonly title: string;
  readonly data?: Record<string, unknown>;
}

export interface RecordPatch {
  readonly title?: string;
  readonly data?: Record<string, unknown>;
}

export interface TenantRecord {
  readonly id: string;
  readonly tenantId: string;
  readonly title: string;
  readonly data: Readonly<Record<string, unknown>>;
  readonly createdBy: string;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface MemberRecord {
  readonly tenantId: string;
  readonly userId: string;
  readonly role: Role;
  readonly updatedAt: string;
}

export interface AuditEntry {
  readonly seq: number;
  readonly tenantId: string;
  readonly actorId: string;
  readonly actorRole: string;
  readonly action: string;
  readonly resourceId: string | null;
  readonly outcome: 'allowed' | 'denied';
  readonly reason: string | null;
  readonly at: string;
}

function freezeClone<T>(value: T): T {
  const copy = structuredClone(value);
  return deepFreeze(copy);
}

function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const key of Object.keys(value as Record<string, unknown>)) {
      deepFreeze((value as Record<string, unknown>)[key]);
    }
  }
  return value;
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

export class TenantScopedStore {
  // Partitioned by tenantId so lookups can never traverse another tenant's records.
  readonly #records = new Map<string, Map<string, TenantRecord>>();
  readonly #members = new Map<string, Map<string, MemberRecord>>();
  readonly #audit = new Map<string, AuditEntry[]>();
  #seq = 0;

  #requireContext(ctx: TenantContext): TenantContext {
    if (!ctx || typeof ctx !== 'object') {
      throw new TenantAccessError('INVALID_CONTEXT', 'TenantContext is required');
    }
    if (!isNonEmptyString(ctx.tenantId)) {
      throw new TenantAccessError('INVALID_CONTEXT', 'tenantId is required');
    }
    if (!isNonEmptyString(ctx.userId)) {
      throw new TenantAccessError('INVALID_CONTEXT', 'userId is required');
    }
    if (!isValidRole(ctx.role)) {
      this.#log(ctx.tenantId, ctx.userId, String(ctx.role), 'context:validate', null, 'denied', 'unknown_actor_role');
      throw new TenantAccessError('FORBIDDEN', 'Unknown role');
    }
    return ctx;
  }

  #requirePermission(ctx: TenantContext, permission: Permission, resourceId: string | null): void {
    if (!hasPermission(ctx.role, permission)) {
      this.#log(ctx.tenantId, ctx.userId, ctx.role, permission, resourceId, 'denied', `missing_permission:${permission}`);
      throw new TenantAccessError('FORBIDDEN', `Role '${ctx.role}' lacks permission '${permission}'`);
    }
  }

  #tenantRecords(tenantId: string): Map<string, TenantRecord> {
    let bucket = this.#records.get(tenantId);
    if (!bucket) {
      bucket = new Map();
      this.#records.set(tenantId, bucket);
    }
    return bucket;
  }

  #tenantMembers(tenantId: string): Map<string, MemberRecord> {
    let bucket = this.#members.get(tenantId);
    if (!bucket) {
      bucket = new Map();
      this.#members.set(tenantId, bucket);
    }
    return bucket;
  }

  #log(
    tenantId: string,
    actorId: string,
    actorRole: string,
    action: string,
    resourceId: string | null,
    outcome: 'allowed' | 'denied',
    reason: string | null,
  ): void {
    let log = this.#audit.get(tenantId);
    if (!log) {
      log = [];
      this.#audit.set(tenantId, log);
    }
    log.push(
      Object.freeze({
        seq: ++this.#seq,
        tenantId,
        actorId,
        actorRole,
        action,
        resourceId,
        outcome,
        reason,
        at: new Date().toISOString(),
      }),
    );
  }

  #countOwners(members: Map<string, MemberRecord>): number {
    let count = 0;
    for (const member of members.values()) {
      if (member.role === 'owner') count += 1;
    }
    return count;
  }

  provisionTenant(tenantId: string, ownerUserId: string): TenantContext {
    if (!isNonEmptyString(tenantId) || !isNonEmptyString(ownerUserId)) {
      throw new TenantAccessError('INVALID_CONTEXT', 'tenantId and ownerUserId are required');
    }
    const members = this.#tenantMembers(tenantId);
    if (members.size > 0) {
      throw new TenantAccessError('FORBIDDEN', `Tenant '${tenantId}' is already provisioned`);
    }
    const now = new Date().toISOString();
    members.set(ownerUserId, Object.freeze({ tenantId, userId: ownerUserId, role: 'owner', updatedAt: now }));
    this.#log(tenantId, ownerUserId, 'owner', 'tenant:provision', tenantId, 'allowed', null);
    return Object.freeze({ tenantId, userId: ownerUserId, role: 'owner' });
  }

  create(ctx: TenantContext, input: RecordInput): TenantRecord {
    const valid = this.#requireContext(ctx);
    this.#requirePermission(valid, 'resource:create', null);
    if (!isNonEmptyString(input.title)) {
      this.#log(valid.tenantId, valid.userId, valid.role, 'resource:create', null, 'denied', 'invalid_title');
      throw new TenantAccessError('INVALID_CONTEXT', 'title is required');
    }
    const now = new Date().toISOString();
    const record: TenantRecord = freezeClone({
      id: randomUUID(),
      tenantId: valid.tenantId,
      title: input.title,
      data: input.data ?? {},
      createdBy: valid.userId,
      createdAt: now,
      updatedAt: now,
    });
    this.#tenantRecords(valid.tenantId).set(record.id, record);
    this.#log(valid.tenantId, valid.userId, valid.role, 'resource:create', record.id, 'allowed', null);
    return freezeClone(record);
  }

  get(ctx: TenantContext, recordId: string): TenantRecord | null {
    const valid = this.#requireContext(ctx);
    this.#requirePermission(valid, 'resource:read', recordId);
    const record = this.#records.get(valid.tenantId)?.get(recordId);
    if (!record || record.tenantId !== valid.tenantId) {
      this.#log(valid.tenantId, valid.userId, valid.role, 'resource:read', recordId, 'denied', 'not_found_in_tenant');
      return null;
    }
    this.#log(valid.tenantId, valid.userId, valid.role, 'resource:read', recordId, 'allowed', null);
    return freezeClone(record);
  }

  list(ctx: TenantContext): TenantRecord[] {
    const valid = this.#requireContext(ctx);
    this.#requirePermission(valid, 'resource:read', null);
    const bucket = this.#records.get(valid.tenantId);
    const items = bucket ? Array.from(bucket.values(), (r) => freezeClone(r)) : [];
    this.#log(valid.tenantId, valid.userId, valid.role, 'resource:list', null, 'allowed', null);
    return items;
  }

  update(ctx: TenantContext, recordId: string, patch: RecordPatch): TenantRecord {
    const valid = this.#requireContext(ctx);
    this.#requirePermission(valid, 'resource:update', recordId);
    const bucket = this.#records.get(valid.tenantId);
    const existing = bucket?.get(recordId);
    if (!existing || existing.tenantId !== valid.tenantId) {
      this.#log(valid.tenantId, valid.userId, valid.role, 'resource:update', recordId, 'denied', 'not_found_in_tenant');
      throw new TenantAccessError('NOT_FOUND', 'Record not found in tenant');
    }
    if (patch.title !== undefined && !isNonEmptyString(patch.title)) {
      this.#log(valid.tenantId, valid.userId, valid.role, 'resource:update', recordId, 'denied', 'invalid_title');
      throw new TenantAccessError('INVALID_CONTEXT', 'title must be non-empty');
    }
    const updated: TenantRecord = freezeClone({
      ...existing,
      title: patch.title ?? existing.title,
      data: patch.data ?? existing.data,
      updatedAt: new Date().toISOString(),
    });
    bucket!.set(recordId, updated);
    this.#log(valid.tenantId, valid.userId, valid.role, 'resource:update', recordId, 'allowed', null);
    return freezeClone(updated);
  }

  remove(ctx: TenantContext, recordId: string): void {
    const valid = this.#requireContext(ctx);
    this.#requirePermission(valid, 'resource:delete', recordId);
    const bucket = this.#records.get(valid.tenantId);
    const existing = bucket?.get(recordId);
    if (!existing || existing.tenantId !== valid.tenantId) {
      this.#log(valid.tenantId, valid.userId, valid.role, 'resource:delete', recordId, 'denied', 'not_found_in_tenant');
      throw new TenantAccessError('NOT_FOUND', 'Record not found in tenant');
    }
    bucket!.delete(recordId);
    this.#log(valid.tenantId, valid.userId, valid.role, 'resource:delete', recordId, 'allowed', null);
  }

  listMembers(ctx: TenantContext): MemberRecord[] {
    const valid = this.#requireContext(ctx);
    this.#requirePermission(valid, 'member:read', null);
    const bucket = this.#members.get(valid.tenantId);
    const items = bucket ? Array.from(bucket.values(), (m) => freezeClone(m)) : [];
    this.#log(valid.tenantId, valid.userId, valid.role, 'member:read', null, 'allowed', null);
    return items;
  }

  assignRole(ctx: TenantContext, targetUserId: string, nextRole: Role): MemberRecord {
    const valid = this.#requireContext(ctx);
    if (!isNonEmptyString(targetUserId)) {
      this.#log(valid.tenantId, valid.userId, valid.role, 'member:assign_role', null, 'denied', 'invalid_target_user');
      throw new TenantAccessError('INVALID_CONTEXT', 'targetUserId is required');
    }
    const members = this.#tenantMembers(valid.tenantId);
    const existing = members.get(targetUserId) ?? null;
    const decision = canAssignRole(valid.role, existing?.role ?? null, nextRole);
    if (!decision.allowed) {
      const code: AccessErrorCode = decision.reason?.startsWith('privilege_escalation')
        ? 'PRIVILEGE_ESCALATION'
        : 'FORBIDDEN';
      this.#log(valid.tenantId, valid.userId, valid.role, 'member:assign_role', targetUserId, 'denied', decision.reason);
      throw new TenantAccessError(code, `Role assignment denied: ${decision.reason}`);
    }
    if (existing?.role === 'owner' && nextRole !== 'owner' && this.#countOwners(members) <= 1) {
      this.#log(valid.tenantId, valid.userId, valid.role, 'member:assign_role', targetUserId, 'denied', 'last_owner');
      throw new TenantAccessError('LAST_OWNER', 'Cannot demote the last owner of a tenant');
    }
    const member: MemberRecord = Object.freeze({
      tenantId: valid.tenantId,
      userId: targetUserId,
      role: nextRole,
      updatedAt: new Date().toISOString(),
    });
    members.set(targetUserId, member);
    this.#log(valid.tenantId, valid.userId, valid.role, 'member:assign_role', targetUserId, 'allowed', null);
    return freezeClone(member);
  }

  removeMember(ctx: TenantContext, targetUserId: string): void {
    const valid = this.#requireContext(ctx);
    const members = this.#members.get(valid.tenantId);
    const existing = members?.get(targetUserId);
    if (!existing) {
      this.#log(valid.tenantId, valid.userId, valid.role, 'member:remove', targetUserId, 'denied', 'member_not_found');
      throw new TenantAccessError('NOT_FOUND', 'Member not found in tenant');
    }
    const decision = canRemoveMember(valid.role, existing.role);
    if (!decision.allowed) {
      const code: AccessErrorCode = decision.reason?.startsWith('privilege_escalation')
        ? 'PRIVILEGE_ESCALATION'
        : 'FORBIDDEN';
      this.#log(valid.tenantId, valid.userId, valid.role, 'member:remove', targetUserId, 'denied', decision.reason);
      throw new TenantAccessError(code, `Member removal denied: ${decision.reason}`);
    }
    if (existing.role === 'owner' && this.#countOwners(members!) <= 1) {
      this.#log(valid.tenantId, valid.userId, valid.role, 'member:remove', targetUserId, 'denied', 'last_owner');
      throw new TenantAccessError('LAST_OWNER', 'Cannot remove the last owner of a tenant');
    }
    members!.delete(targetUserId);
    this.#log(valid.tenantId, valid.userId, valid.role, 'member:remove', targetUserId, 'allowed', null);
  }

  getAuditLog(ctx: TenantContext): readonly AuditEntry[] {
    const valid = this.#requireContext(ctx);
    this.#requirePermission(valid, 'audit:read', null);
    const entries = this.#audit.get(valid.tenantId) ?? [];
    return Object.freeze(entries.map((entry) => Object.freeze({ ...entry })));
  }
}

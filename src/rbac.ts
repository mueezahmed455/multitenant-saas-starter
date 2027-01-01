export type Role = 'owner' | 'admin' | 'member' | 'viewer';

export type Permission =
  | 'resource:read'
  | 'resource:create'
  | 'resource:update'
  | 'resource:delete'
  | 'member:read'
  | 'member:assign_role'
  | 'member:remove'
  | 'audit:read'
  | 'tenant:delete';

export interface PolicyDecision {
  readonly allowed: boolean;
  readonly reason: string | null;
}

export const ROLE_PERMISSIONS: Readonly<Record<Role, ReadonlySet<Permission>>> = Object.freeze({
  owner: new Set<Permission>([
    'resource:read',
    'resource:create',
    'resource:update',
    'resource:delete',
    'member:read',
    'member:assign_role',
    'member:remove',
    'audit:read',
    'tenant:delete',
  ]),
  admin: new Set<Permission>([
    'resource:read',
    'resource:create',
    'resource:update',
    'resource:delete',
    'member:read',
    'member:assign_role',
    'member:remove',
    'audit:read',
  ]),
  member: new Set<Permission>([
    'resource:read',
    'resource:create',
    'resource:update',
    'member:read',
  ]),
  viewer: new Set<Permission>([
    'resource:read',
    'member:read',
  ]),
});

const ALLOW: PolicyDecision = Object.freeze({ allowed: true, reason: null });

function deny(reason: string): PolicyDecision {
  return Object.freeze({ allowed: false, reason });
}

export function isValidRole(role: unknown): role is Role {
  return typeof role === 'string' && Object.hasOwn(ROLE_PERMISSIONS, role);
}

export function hasPermission(role: unknown, permission: unknown): boolean {
  if (!isValidRole(role) || typeof permission !== 'string') {
    return false;
  }
  return ROLE_PERMISSIONS[role].has(permission as Permission);
}

export function canAssignRole(
  actorRole: unknown,
  targetCurrentRole: Role | null,
  nextRole: unknown,
): PolicyDecision {
  if (!isValidRole(actorRole)) {
    return deny('unknown_actor_role');
  }
  if (!hasPermission(actorRole, 'member:assign_role')) {
    return deny('missing_permission:member:assign_role');
  }
  if (!isValidRole(nextRole)) {
    return deny('unknown_target_role');
  }
  if (targetCurrentRole !== null && !isValidRole(targetCurrentRole)) {
    return deny('unknown_current_role');
  }
  if (actorRole !== 'owner' && (nextRole === 'owner' || targetCurrentRole === 'owner')) {
    return deny('privilege_escalation:only_owner_can_manage_owner');
  }
  return ALLOW;
}

export function canRemoveMember(
  actorRole: unknown,
  targetRole: unknown,
): PolicyDecision {
  if (!isValidRole(actorRole)) {
    return deny('unknown_actor_role');
  }
  if (!hasPermission(actorRole, 'member:remove')) {
    return deny('missing_permission:member:remove');
  }
  if (!isValidRole(targetRole)) {
    return deny('unknown_target_role');
  }
  if (actorRole !== 'owner' && targetRole === 'owner') {
    return deny('privilege_escalation:only_owner_can_remove_owner');
  }
  return ALLOW;
}

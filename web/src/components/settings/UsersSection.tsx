import React from 'react';
import { Button } from '@ui-sdk/react/button';
import {
  PasswordInput,
  PasswordInputControl,
  PasswordInputToggle,
} from '@ui-sdk/react/password-input';
import {
  ExpandableSegment,
  HoverCard,
  HoverCardArrow,
  HoverCardContent,
  HoverCardTrigger,
  IconClose,
  Popover,
  PopoverArrow,
  PopoverClose,
  PopoverContent,
  PopoverTitle,
  PopoverTrigger,
  SectionSpinner,
  Select,
  TableSkeleton,
} from '@siembox/ui/react';
import type { GuardAgentChangeDetails } from '../../agent/consoleAgent';
import type { Principal, RoleType, UserRecord } from '../../types';
import { formatRelativeAge } from '../../utils/format';
import {
  NON_PRIVILEGED_ROLE_OPTIONS,
  ROLE_OPTIONS,
  ROLE_PERMISSIONS_MATRIX,
  isPrivilegedRole,
} from './types';

export interface UsersSectionProps {
  isDemo: boolean;
  canAdmin: boolean;
  canManageOwners: boolean;
  canViewUsers: boolean;
  principal: Principal | null;
  users: UserRecord[] | null;
  usersLoading: boolean;
  usersBusy: boolean;
  usersError: string | null;
  newUserEmail: string;
  onNewUserEmailChange: (val: string) => void;
  newUserPassword: string;
  onNewUserPasswordChange: (val: string) => void;
  newUserRole: RoleType;
  onNewUserRoleChange: (val: RoleType) => void;
  onCreateUser: (e: React.FormEvent) => void;
  onUserCreateSource: (source: string | undefined) => void;
  onUpdateUserRole: (u: UserRecord, role: RoleType, details?: GuardAgentChangeDetails) => void;
  onToggleUserDisabled: (u: UserRecord, details?: GuardAgentChangeDetails) => void;
  onDeleteUser: (u: UserRecord, details?: GuardAgentChangeDetails) => void;
}

export function UsersSection({
  isDemo,
  canAdmin,
  canManageOwners,
  canViewUsers,
  principal,
  users,
  usersLoading,
  usersBusy,
  usersError,
  newUserEmail,
  onNewUserEmailChange,
  newUserPassword,
  onNewUserPasswordChange,
  newUserRole,
  onNewUserRoleChange,
  onCreateUser,
  onUserCreateSource,
  onUpdateUserRole,
  onToggleUserDisabled,
  onDeleteUser,
}: UsersSectionProps): React.JSX.Element {
  return (
    <>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <span className="sbx-panel-title">Users &amp; Permissions</span>
          <Popover>
            <PopoverTrigger
              render={
                <button
                  type="button"
                  className="sbx-m3b-info-btn"
                  aria-label="RBAC matrix — Compare 5-role RBAC permissions"
                >
                  RBAC matrix
                </button>
              }
            />
            <PopoverContent side="bottom" align="start">
              <PopoverArrow />
              <div className="sbx-m3b-popover-meta">
                <div className="sbx-topbar-popover-head">
                  <PopoverTitle>5-Role Workspace RBAC</PopoverTitle>
                  <PopoverClose aria-label="Close RBAC matrix">
                    <IconClose size={11} />
                  </PopoverClose>
                </div>
                <div className="sbx-m3b-kv-list mono">
                  {ROLE_OPTIONS.map((r) => (
                    <div key={r.value} className="sbx-m3b-kv-row">
                      <span>{r.label}</span>
                      <span>{r.hint}</span>
                    </div>
                  ))}
                </div>
              </div>
            </PopoverContent>
          </Popover>
        </div>
        {usersLoading && <SectionSpinner label="Loading" />}
      </div>

      {isDemo && (
        <div className="sbx-readonly-notice">
          Read-only demo: seeded 5-role RBAC roster shown below. User mutations require an
          authenticated admin or owner.
        </div>
      )}
      {!isDemo && !canViewUsers ? (
        <div className="sbx-readonly-notice" data-testid="settings-users-readonly">
          <strong>Admin or owner role required.</strong> Viewing and managing workspace accounts is
          restricted to admin and owner roles.
        </div>
      ) : (
        <>
          {usersError && (
            <div className="sbx-toast" role="alert">
              {usersError}
            </div>
          )}

          <div className="sbx-table-wrap">
            <table className="sbx-table sbx-table-compact sbx-settings-table" style={{ minWidth: 680 }}>
              <colgroup>
                <col />
                <col style={{ width: 148 }} />
                <col style={{ width: 84 }} />
                <col style={{ width: 140 }} />
                <col style={{ width: 164 }} />
              </colgroup>
              <thead>
                <tr>
                  <th>Email</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th>Last Login</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {users === null && usersLoading ? (
                  <TableSkeleton columns={5} rows={4} />
                ) : (users ?? []).length === 0 ? (
                  <tr>
                    <td colSpan={5} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 16 }}>
                      No users registered in this workspace.
                    </td>
                  </tr>
                ) : (
                  (users ?? []).map((u) => {
                    const isSelf = Boolean(
                      principal &&
                        ((principal.user_id && u.id === principal.user_id) ||
                          (principal.email &&
                            u.email.toLowerCase() === principal.email.toLowerCase()))
                    );
                    const rowLocked =
                      isDemo || !canAdmin || (isPrivilegedRole(u.role) && !canManageOwners);
                    const roleInfo =
                      ROLE_PERMISSIONS_MATRIX[u.role.toLowerCase()] ??
                      ROLE_PERMISSIONS_MATRIX.viewer;
                    return (
                      <tr key={u.id} data-testid={`user-row-${u.email}`}>
                        <td className="mono" style={{ fontSize: 11.5 }}>
                          <ExpandableSegment>{u.email}</ExpandableSegment>
                        </td>
                        <td>
                          {rowLocked ? (
                            <HoverCard delay={250} closeDelay={120}>
                              <HoverCardTrigger
                                render={
                                  <button
                                    type="button"
                                    className="sbx-badge sbx-badge-low mono"
                                    aria-label={`RBAC permissions for ${u.email} (${u.role})`}
                                  >
                                    {u.role}
                                  </button>
                                }
                              />
                              <HoverCardContent side="top" align="start">
                                <HoverCardArrow />
                                <div className="sbx-ui-card-meta">
                                  <div className="sbx-ui-card-title">
                                    Role: <span className="mono">{u.role}</span>
                                  </div>
                                  <p style={{ margin: 0, fontSize: 11.5, color: 'var(--text-secondary)' }}>
                                    {roleInfo.summary}
                                  </p>
                                  <div className="sbx-m3b-perm-list">
                                    {roleInfo.capabilities.map((cap) => (
                                      <span key={cap} className="sbx-badge sbx-badge-low">
                                        {cap}
                                      </span>
                                    ))}
                                  </div>
                                </div>
                              </HoverCardContent>
                            </HoverCard>
                          ) : (
                            <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                              <Select
                                ariaLabel={`Role for ${u.email}`}
                                mono
                                value={u.role}
                                disabled={usersBusy}
                                options={canManageOwners ? ROLE_OPTIONS : NON_PRIVILEGED_ROLE_OPTIONS}
                                data-agent-confirm={`Change RBAC role for ${u.email}`}
                                onChange={(v, details) => onUpdateUserRole(u, v as RoleType, details)}
                              />
                              <HoverCard delay={250} closeDelay={120}>
                                <HoverCardTrigger
                                  render={
                                    <button
                                      type="button"
                                      className="sbx-m3b-info-btn"
                                      aria-label={`Inspect permissions for ${u.email}`}
                                    >
                                      ?
                                    </button>
                                  }
                                />
                                <HoverCardContent side="top" align="start">
                                  <HoverCardArrow />
                                  <div className="sbx-ui-card-meta">
                                    <div className="sbx-ui-card-title">
                                      Role: <span className="mono">{u.role}</span>
                                    </div>
                                    <p style={{ margin: 0, fontSize: 11.5, color: 'var(--text-secondary)' }}>
                                      {roleInfo.summary}
                                    </p>
                                    <div className="sbx-m3b-perm-list">
                                      {roleInfo.capabilities.map((cap) => (
                                        <span key={cap} className="sbx-badge sbx-badge-low">
                                          {cap}
                                        </span>
                                      ))}
                                    </div>
                                  </div>
                                </HoverCardContent>
                              </HoverCard>
                            </div>
                          )}
                        </td>
                        <td>
                          {u.disabled_at ? (
                            <span className="sbx-badge sbx-badge-critical">disabled</span>
                          ) : (
                            <span className="sbx-badge sbx-badge-low">active</span>
                          )}
                        </td>
                        <td className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                          {u.last_login_at ? formatRelativeAge(u.last_login_at) : '—'}
                        </td>
                        <td style={{ textAlign: 'right' }}>
                          <div style={{ display: 'inline-flex', gap: 4 }}>
                            <Button
                              type="button"
                              className="sbx-btn sbx-btn-xs"
                              disabled={rowLocked || isSelf || usersBusy}
                              title={isSelf ? 'Cannot disable your own active account' : undefined}
                              aria-label={`${u.disabled_at ? 'Enable' : 'Disable'} user ${u.email}`}
                              data-agent-confirm={`${u.disabled_at ? 'Enable' : 'Disable'} user ${u.email}`}
                              onClick={(_e, details) => onToggleUserDisabled(u, details)}
                            >
                              {u.disabled_at ? 'Enable' : 'Disable'}
                            </Button>
                            <Button
                              type="button"
                              className="sbx-btn sbx-btn-danger sbx-btn-xs"
                              disabled={rowLocked || isSelf || usersBusy}
                              title={isSelf ? 'Cannot delete your own active account' : undefined}
                              aria-label={`Delete user ${u.email}`}
                              data-agent-confirm={`Delete user ${u.email}`}
                              onClick={(_e, details) => onDeleteUser(u, details)}
                            >
                              Delete
                            </Button>
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          <form className="sbx-settings-card" onSubmit={onCreateUser}>
            <div className="sbx-panel-title">Add Workspace User</div>
            <div className="sbx-settings-grid-3">
              <div className="sbx-m3b-field">
                <label htmlFor="settings-new-user-email" className="sbx-field-label">
                  Email
                </label>
                <input
                  id="settings-new-user-email"
                  aria-label="New User Email"
                  type="email"
                  required
                  className="sbx-input mono"
                  disabled={isDemo || !canAdmin}
                  placeholder="analyst@acme-shop.com"
                  value={newUserEmail}
                  onChange={(e) => onNewUserEmailChange(e.target.value)}
                />
              </div>
              <div className="sbx-m3b-field">
                <label htmlFor="settings-new-user-pw" className="sbx-field-label">
                  Password
                </label>
                <PasswordInput
                  value={newUserPassword}
                  onValueChange={onNewUserPasswordChange}
                  required
                  disabled={isDemo || !canAdmin}
                  autoComplete="new-password"
                >
                  <PasswordInputControl
                    id="settings-new-user-pw"
                    aria-label="New User Password"
                    minLength={8}
                    className="sbx-input"
                    placeholder="Min 8 chars"
                    data-agent-secret=""
                    onChange={(e) => onNewUserPasswordChange(e.target.value)}
                  />
                  <PasswordInputToggle aria-label="Show or hide user credential">
                    {(st) => (st.visible ? 'Hide' : 'Show')}
                  </PasswordInputToggle>
                </PasswordInput>
              </div>
              <div className="sbx-m3b-field">
                <span className="sbx-field-label">RBAC Role</span>
                <Select
                  ariaLabel="New User Role"
                  mono
                  value={newUserRole}
                  disabled={isDemo || !canAdmin}
                  options={canManageOwners ? ROLE_OPTIONS : NON_PRIVILEGED_ROLE_OPTIONS}
                  onChange={(v) => onNewUserRoleChange(v as RoleType)}
                />
              </div>
            </div>
            <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
              <Button
                type="submit"
                className="sbx-btn sbx-btn-primary"
                disabled={isDemo || !canAdmin || usersBusy}
                data-agent-confirm="Create workspace user"
                onClick={(_e, details) => onUserCreateSource(details.source)}
              >
                {isDemo ? 'Read-only demo' : 'Add User'}
              </Button>
            </div>
          </form>
        </>
      )}
    </>
  );
}

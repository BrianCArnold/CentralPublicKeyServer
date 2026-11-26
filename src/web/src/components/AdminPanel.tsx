import { useCallback, useEffect, useState } from 'react';
import { api } from '../api';
import { ApiError, type AdminUser, type AdminUserDetail, type SshKey } from '../types';
import AdminUserCard from './AdminUserCard';

interface Props {
  /** The signed-in administrator, so their own row can be marked and protected. */
  currentUsername: string;
}

export default function AdminPanel({ currentUsername }: Props) {
  const [query, setQuery] = useState('');
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [detail, setDetail] = useState<AdminUserDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const message = (err: unknown, fallback: string) => (err instanceof ApiError ? err.message : fallback);

  // Typing filters the list, so the request is held back until the typing stops rather than
  // firing a query per keystroke.
  useEffect(() => {
    let cancelled = false;
    const timer = window.setTimeout(async () => {
      try {
        const rows = await api.admin.listUsers(query.trim());
        if (!cancelled) {
          setUsers(rows);
        }
      } catch (err) {
        if (!cancelled) {
          setError(message(err, 'Could not load the user list.'));
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    }, query === '' ? 0 : 250);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [query]);

  const openUser = useCallback(async (username: string) => {
    setError(null);
    setBusy(true);

    try {
      setDetail(await api.admin.getUser(username));
    } catch (err) {
      setError(message(err, 'Could not load that account.'));
    } finally {
      setBusy(false);
    }
  }, []);

  /** Keeps the row in the list and the open card showing the same thing after a change. */
  function applyUser(updated: AdminUser) {
    setUsers((current) => current.map((u) => (u.username === updated.username ? updated : u)));
    setDetail((current) => (current && current.user.username === updated.username ? { ...current, user: updated } : current));
  }

  async function handleSetDisabled(username: string, isDisabled: boolean) {
    if (
      isDisabled &&
      !window.confirm(`Disable ${username}? Their key page will go empty and they will not be able to sign in.`)
    ) {
      return;
    }

    setError(null);
    setBusy(true);

    try {
      applyUser(await api.admin.setUserDisabled(username, isDisabled));
    } catch (err) {
      setError(message(err, 'Could not change that account.'));
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteKey(username: string, key: SshKey) {
    if (!window.confirm(`Remove "${key.name}" from ${username}? Anything relying on this key will stop working.`)) {
      return;
    }

    setError(null);
    setBusy(true);

    try {
      await api.admin.deleteUserKey(username, key.id);
      setDetail((current) =>
        current && current.user.username === username
          ? {
              user: {
                ...current.user,
                keyCount: current.user.keyCount - 1,
                enabledKeyCount: current.user.enabledKeyCount - (key.isEnabled ? 1 : 0),
              },
              keys: current.keys.filter((k) => k.id !== key.id),
            }
          : current,
      );
      setUsers((current) =>
        current.map((u) =>
          u.username === username
            ? {
                ...u,
                keyCount: u.keyCount - 1,
                enabledKeyCount: u.enabledKeyCount - (key.isEnabled ? 1 : 0),
              }
            : u,
        ),
      );
    } catch (err) {
      setError(message(err, 'Could not remove that key.'));
    } finally {
      setBusy(false);
    }
  }

  async function handleAddAlias(username: string, alias: string): Promise<boolean> {
    setError(null);
    setBusy(true);

    try {
      applyUser(await api.admin.addAlias(username, alias));
      return true;
    } catch (err) {
      setError(message(err, 'Could not add that alias.'));
      return false;
    } finally {
      setBusy(false);
    }
  }

  async function handleRemoveAlias(username: string, alias: string) {
    if (!window.confirm(`Remove the alias "${alias}"? Hosts fetching that name will get an empty page.`)) {
      return;
    }

    setError(null);
    setBusy(true);

    try {
      await api.admin.removeAlias(username, alias);
      const without = (u: AdminUser) => ({ ...u, aliases: u.aliases.filter((a) => a.alias !== alias) });
      setUsers((current) => current.map((u) => (u.username === username ? without(u) : u)));
      setDetail((current) =>
        current && current.user.username === username ? { ...current, user: without(current.user) } : current,
      );
    } catch (err) {
      setError(message(err, 'Could not remove that alias.'));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      {error && (
        <div className="alert alert-danger d-flex justify-content-between align-items-center" role="alert">
          <span>{error}</span>
          <button type="button" className="btn-close" aria-label="Dismiss" onClick={() => setError(null)} />
        </div>
      )}

      {detail && (
        <AdminUserCard
          detail={detail}
          isSelf={detail.user.username === currentUsername}
          busy={busy}
          onClose={() => setDetail(null)}
          onSetDisabled={(isDisabled) => void handleSetDisabled(detail.user.username, isDisabled)}
          onDeleteKey={(key) => void handleDeleteKey(detail.user.username, key)}
          onAddAlias={(alias) => handleAddAlias(detail.user.username, alias)}
          onRemoveAlias={(alias) => void handleRemoveAlias(detail.user.username, alias)}
        />
      )}

      <div className="card shadow-sm">
        <div className="card-header bg-body-tertiary d-flex flex-wrap justify-content-between align-items-center gap-2">
          <h2 className="h6 mb-0">Accounts</h2>
          <input
            type="search"
            className="form-control form-control-sm w-auto"
            placeholder="Search name, email or alias"
            aria-label="Search accounts"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>

        {loading ? (
          <div className="card-body text-center py-5">
            <div className="spinner-border text-secondary" role="status">
              <span className="visually-hidden">Loading</span>
            </div>
          </div>
        ) : users.length === 0 ? (
          <div className="card-body text-center text-body-secondary py-5">
            <p className="mb-0">
              {query.trim() === '' ? 'Nobody has signed in yet.' : 'No account matches that search.'}
            </p>
          </div>
        ) : (
          <ul className="list-group list-group-flush">
            {users.map((user) => (
              <li key={user.username} className="list-group-item py-3">
                <div className="d-flex flex-wrap justify-content-between align-items-start gap-2">
                  <div className="me-auto">
                    <div className="d-flex align-items-center flex-wrap gap-2 mb-1">
                      <span className="fw-semibold font-monospace">{user.username}</span>
                      {user.username === currentUsername && <span className="badge text-bg-primary">You</span>}
                      {user.isDisabled && <span className="badge text-bg-danger">Disabled</span>}
                      {user.aliases.map((alias) => (
                        <span key={alias.alias} className="badge border text-body-secondary font-monospace">
                          {alias.alias}
                        </span>
                      ))}
                    </div>
                    <div className="small text-body-secondary">
                      {user.displayName ?? '—'}
                      {user.email && ` · ${user.email}`}
                    </div>
                    <div className="small text-body-secondary">
                      {user.keyCount} {user.keyCount === 1 ? 'key' : 'keys'}
                      {user.keyCount > 0 && `, ${user.enabledKeyCount} published`}
                    </div>
                  </div>

                  <button
                    type="button"
                    className="btn btn-sm btn-outline-secondary"
                    disabled={busy}
                    onClick={() => void openUser(user.username)}
                  >
                    Manage
                  </button>
                </div>
              </li>
            ))}
          </ul>
        )}
      </div>
    </>
  );
}

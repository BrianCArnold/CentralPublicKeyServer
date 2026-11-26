import { useCallback, useEffect, useState } from 'react';
import { api } from './api';
import { ApiError, type CurrentUser, type SshKey } from './types';
import LoginPage from './components/LoginPage';
import AdminPanel from './components/AdminPanel';
import AddKeyForm from './components/AddKeyForm';
import GitHubImportForm from './components/GitHubImportForm';
import KeyList from './components/KeyList';
import PublicUrlCard from './components/PublicUrlCard';

export default function App() {
  const [user, setUser] = useState<CurrentUser | null>(null);
  const [keys, setKeys] = useState<SshKey[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyKeyId, setBusyKeyId] = useState<number | null>(null);
  const [view, setView] = useState<'keys' | 'admin'>('keys');

  const loadKeys = useCallback(async () => {
    try {
      setKeys(await api.listKeys());
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not load your keys.');
    }
  }, []);

  // One call on start-up tells us whether the session cookie is still good, and doubles as the
  // request that seeds the anti-forgery token used by everything that follows.
  useEffect(() => {
    let cancelled = false;

    (async () => {
      try {
        const current = await api.getCurrentUser();
        if (!cancelled) {
          setUser(current);
        }
      } catch {
        // Not signed in; the login form is the right landing place.
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    })();

    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (user) {
      void loadKeys();
    }
  }, [user, loadKeys]);

  async function handleSignOut() {
    try {
      await api.logout();
    } finally {
      setUser(null);
      setKeys([]);
      setView('keys');
    }
  }

  async function handleToggleEnabled(key: SshKey) {
    setError(null);
    setBusyKeyId(key.id);

    try {
      const updated = await api.setKeyEnabled(key.id, !key.isEnabled);
      setKeys((current) => current.map((k) => (k.id === updated.id ? updated : k)));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not update that key.');
    } finally {
      setBusyKeyId(null);
    }
  }

  async function handleDelete(key: SshKey) {
    if (!window.confirm(`Remove "${key.name}"? Anything relying on this key will stop working.`)) {
      return;
    }

    setError(null);
    setBusyKeyId(key.id);

    try {
      await api.deleteKey(key.id);
      setKeys((current) => current.filter((k) => k.id !== key.id));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not remove that key.');
    } finally {
      setBusyKeyId(null);
    }
  }

  if (loading) {
    return (
      <div className="container py-5 text-center">
        <div className="spinner-border text-secondary" role="status">
          <span className="visually-hidden">Loading</span>
        </div>
      </div>
    );
  }

  if (!user) {
    return <LoginPage onSignedIn={setUser} />;
  }

  return (
    <>
      <nav className="navbar navbar-expand bg-body-tertiary border-bottom">
        <div className="container">
          <span className="navbar-brand mb-0 h1">SSH Key Directory</span>
          <div className="d-flex align-items-center gap-3">
            {user.isAdministrator && (
              <div className="btn-group btn-group-sm" role="group" aria-label="Section">
                <button
                  type="button"
                  className={`btn ${view === 'keys' ? 'btn-secondary' : 'btn-outline-secondary'}`}
                  onClick={() => setView('keys')}
                >
                  My keys
                </button>
                <button
                  type="button"
                  className={`btn ${view === 'admin' ? 'btn-secondary' : 'btn-outline-secondary'}`}
                  onClick={() => setView('admin')}
                >
                  Administration
                </button>
              </div>
            )}
            <span className="text-body-secondary small d-none d-sm-inline">
              {user.displayName ?? user.username}
            </span>
            <button type="button" className="btn btn-sm btn-danger" onClick={handleSignOut}>
              Sign out
            </button>
          </div>
        </div>
      </nav>

      <main className="container py-4">
        <div className="row justify-content-center">
          <div className="col-12 col-lg-9 col-xl-8">
            {error && (
              <div className="alert alert-danger d-flex justify-content-between align-items-center" role="alert">
                <span>{error}</span>
                <button type="button" className="btn-close" aria-label="Dismiss" onClick={() => setError(null)} />
              </div>
            )}

            {view === 'admin' && user.isAdministrator ? (
              <AdminPanel currentUsername={user.username} />
            ) : (
              <>
                <PublicUrlCard
                  url={user.publicKeysUrl}
                  enabledKeyCount={keys.filter((k) => k.isEnabled).length}
                  aliases={user.aliases}
                />
                <AddKeyForm onAdded={(key) => setKeys((current) => [key, ...current])} />
                {user.canImportFromGitHub && (
                  <GitHubImportForm onImported={(imported) => setKeys((current) => [...imported, ...current])} />
                )}
                <KeyList
                  keys={keys}
                  busyKeyId={busyKeyId}
                  onToggleEnabled={handleToggleEnabled}
                  onDelete={handleDelete}
                />
              </>
            )}
          </div>
        </div>
      </main>
    </>
  );
}

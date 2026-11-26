import { useState, type FormEvent } from 'react';
import { api } from '../api';
import { ApiError, type CurrentUser } from '../types';

interface Props {
  onSignedIn: (user: CurrentUser) => void;
}

export default function LoginPage({ onSignedIn }: Props) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    setBusy(true);

    try {
      onSignedIn(await api.login(username.trim(), password));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not reach the server.');
      setPassword('');
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="container py-5">
      <div className="row justify-content-center">
        <div className="col-12 col-sm-10 col-md-6 col-lg-5">
          <div className="card shadow-sm">
            <div className="card-body p-4">
              <h1 className="h4 mb-1">SSH Key Directory</h1>
              <p className="text-body-secondary small mb-4">Sign in with your domain account.</p>

              {error && (
                <div className="alert alert-danger py-2" role="alert">
                  {error}
                </div>
              )}

              <form onSubmit={handleSubmit} noValidate>
                <div className="mb-3">
                  <label htmlFor="username" className="form-label">
                    Username
                  </label>
                  <input
                    id="username"
                    className="form-control"
                    autoComplete="username"
                    autoFocus
                    required
                    aria-describedby="username-help"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                  />
                  <div id="username-help" className="form-text">
                    Your account name, with or without the domain.
                  </div>
                </div>

                <div className="mb-4">
                  <label htmlFor="password" className="form-label">
                    Password
                  </label>
                  <input
                    id="password"
                    type="password"
                    className="form-control"
                    autoComplete="current-password"
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                </div>

                <button
                  type="submit"
                  className="btn btn-primary w-100"
                  disabled={busy || username.trim() === '' || password === ''}
                >
                  {busy && <span className="spinner-border spinner-border-sm me-2" aria-hidden="true" />}
                  Sign in
                </button>
              </form>
            </div>
          </div>
        </div>
      </div>
    </main>
  );
}

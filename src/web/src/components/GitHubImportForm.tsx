import { useState, type FormEvent } from 'react';
import { api } from '../api';
import { ApiError, type ImportResult, type SshKey } from '../types';

interface Props {
  onImported: (keys: SshKey[]) => void;
}

/** GitHub's own rule: letters, digits and single hyphens, never at either end, up to 39. */
const GITHUB_USERNAME = /^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$/;

export default function GitHubImportForm({ onImported }: Props) {
  const [username, setUsername] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ImportResult | null>(null);
  const [busy, setBusy] = useState(false);

  const trimmed = username.trim();
  const looksLikeUsername = GITHUB_USERNAME.test(trimmed);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    setResult(null);
    setBusy(true);

    try {
      const imported = await api.importGitHubKeys(trimmed);
      setResult(imported);
      onImported(imported.keys);

      // Only clear the box on a clean run. If something was skipped the name is still the
      // context for what is on screen underneath it.
      if (imported.skipped.length === 0) {
        setUsername('');
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not reach the server.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card shadow-sm mb-4">
      <div className="card-header bg-body-tertiary">
        <h2 className="h6 mb-0">Import from GitHub</h2>
      </div>
      <div className="card-body">
        {error && (
          <div className="alert alert-danger py-2" role="alert">
            {error}
          </div>
        )}

        {result && (
          <div className={`alert py-2 ${result.imported > 0 ? 'alert-success' : 'alert-warning'}`} role="status">
            <div>
              {result.imported > 0
                ? `Imported ${result.imported} key${result.imported === 1 ? '' : 's'} from ${result.source}.`
                : `Nothing imported from ${result.source}.`}
            </div>

            {result.skipped.length > 0 && (
              <ul className="mb-0 mt-2 small">
                {result.skipped.map((skip) => (
                  <li key={`${skip.key}-${skip.reason}`}>
                    <code>{skip.key}</code> — {skip.reason}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}

        <form onSubmit={handleSubmit} noValidate>
          <label htmlFor="githubUsername" className="form-label">
            GitHub username
          </label>
          <div className="input-group">
            <span className="input-group-text font-monospace">github.com/</span>
            <input
              id="githubUsername"
              className="form-control"
              maxLength={39}
              placeholder="octocat"
              autoComplete="off"
              spellCheck={false}
              aria-describedby="githubHelp"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
            <span className="input-group-text font-monospace">.keys</span>
            <button type="submit" className="btn btn-primary" disabled={busy || !looksLikeUsername}>
              {busy && <span className="spinner-border spinner-border-sm me-2" aria-hidden="true" />}
              Import
            </button>
          </div>
          <div id="githubHelp" className="form-text">
            Copies the public keys that account publishes on GitHub onto your account here. Keys you already have
            are left alone, and this never reads anything private — the page it fetches is the one anybody can
            open in a browser.
          </div>
        </form>
      </div>
    </div>
  );
}

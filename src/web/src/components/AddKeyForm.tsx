import { useState, type FormEvent } from 'react';
import { api } from '../api';
import { ApiError, type SshKey } from '../types';

interface Props {
  onAdded: (key: SshKey) => void;
}

const PLACEHOLDER = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... you@workstation';

export default function AddKeyForm({ onAdded }: Props) {
  const [name, setName] = useState('');
  const [publicKey, setPublicKey] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    setBusy(true);

    try {
      onAdded(await api.addKey(name.trim(), publicKey.trim()));
      setName('');
      setPublicKey('');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not reach the server.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card shadow-sm mb-4">
      <div className="card-header bg-body-tertiary">
        <h2 className="h6 mb-0">Add a public key</h2>
      </div>
      <div className="card-body">
        {error && (
          <div className="alert alert-danger py-2" role="alert">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} noValidate>
          <div className="mb-3">
            <label htmlFor="keyName" className="form-label">
              Label
            </label>
            <input
              id="keyName"
              className="form-control"
              maxLength={100}
              placeholder="Work laptop"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
            <div className="form-text">Only you see this. It is there so you can tell your keys apart.</div>
          </div>

          <div className="mb-3">
            <label htmlFor="publicKey" className="form-label">
              Public key
            </label>
            <textarea
              id="publicKey"
              className="form-control font-monospace key-line"
              rows={4}
              placeholder={PLACEHOLDER}
              required
              spellCheck={false}
              value={publicKey}
              onChange={(e) => setPublicKey(e.target.value)}
            />
            <div className="form-text">
              Paste the contents of a <code>.pub</code> file, such as <code>~/.ssh/id_ed25519.pub</code>. Never paste a
              private key.
            </div>
          </div>

          <button
            type="submit"
            className="btn btn-primary"
            disabled={busy || name.trim() === '' || publicKey.trim() === ''}
          >
            {busy && <span className="spinner-border spinner-border-sm me-2" aria-hidden="true" />}
            Add key
          </button>
        </form>
      </div>
    </div>
  );
}

import { type SshKey } from '../types';

interface Props {
  keys: SshKey[];
  busyKeyId: number | null;
  onToggleEnabled: (key: SshKey) => void;
  onDelete: (key: SshKey) => void;
}

function formatDate(iso: string): string {
  return new Date(iso).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

export default function KeyList({ keys, busyKeyId, onToggleEnabled, onDelete }: Props) {
  if (keys.length === 0) {
    return (
      <div className="card shadow-sm">
        <div className="card-body text-center text-body-secondary py-5">
          <p className="mb-0">You have no keys yet. Add one above and it will appear on your public page.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="card shadow-sm">
      <div className="card-header bg-body-tertiary d-flex justify-content-between align-items-center">
        <h2 className="h6 mb-0">Your keys</h2>
        <span className="badge text-bg-secondary">{keys.length}</span>
      </div>
      <ul className="list-group list-group-flush">
        {keys.map((key) => (
          <li key={key.id} className="list-group-item py-3">
            <div className="d-flex flex-wrap justify-content-between align-items-start gap-2">
              <div className="me-auto">
                <div className="d-flex align-items-center gap-2 mb-1">
                  <span className="fw-semibold">{key.name}</span>
                  <span className="badge border text-body-secondary">{key.keyType}</span>
                  {!key.isEnabled && <span className="badge text-bg-warning">Disabled</span>}
                </div>
                <div className="font-monospace text-body-secondary fingerprint">{key.fingerprint}</div>
                {key.comment && <div className="small text-body-secondary">{key.comment}</div>}
                <div className="small text-body-secondary">Added {formatDate(key.createdAtUtc)}</div>
              </div>

              <div className="btn-group btn-group-sm" role="group" aria-label={`Actions for ${key.name}`}>
                <button
                  type="button"
                  className="btn btn-outline-secondary"
                  disabled={busyKeyId === key.id}
                  onClick={() => onToggleEnabled(key)}
                >
                  {key.isEnabled ? 'Disable' : 'Enable'}
                </button>
                <button
                  type="button"
                  className="btn btn-outline-danger"
                  disabled={busyKeyId === key.id}
                  onClick={() => onDelete(key)}
                >
                  Remove
                </button>
              </div>
            </div>

            <details className="mt-2">
              <summary className="small text-body-secondary">Show key</summary>
              <pre className="mt-2 mb-0 p-2 bg-body-tertiary border rounded key-line text-wrap">{key.publicKey}</pre>
            </details>
          </li>
        ))}
      </ul>
    </div>
  );
}

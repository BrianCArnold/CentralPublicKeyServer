import { useState, type FormEvent } from 'react';
import { type AdminUserDetail, type SshKey } from '../types';

interface Props {
  detail: AdminUserDetail;
  /** True when the open account is the signed-in administrator's own: it cannot be disabled. */
  isSelf: boolean;
  busy: boolean;
  onClose: () => void;
  onSetDisabled: (isDisabled: boolean) => void;
  onDeleteKey: (key: SshKey) => void;
  onAddAlias: (alias: string) => Promise<boolean>;
  onRemoveAlias: (alias: string) => void;
}

function formatDate(iso: string): string {
  return new Date(iso).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

export default function AdminUserCard({
  detail,
  isSelf,
  busy,
  onClose,
  onSetDisabled,
  onDeleteKey,
  onAddAlias,
  onRemoveAlias,
}: Props) {
  const [alias, setAlias] = useState('');
  const { user, keys } = detail;

  async function handleAddAlias(event: FormEvent) {
    event.preventDefault();

    if (await onAddAlias(alias.trim())) {
      setAlias('');
    }
  }

  return (
    <div className="card shadow-sm mb-4">
      <div className="card-header bg-body-tertiary d-flex flex-wrap justify-content-between align-items-center gap-2">
        <div className="d-flex align-items-center gap-2">
          <h2 className="h6 mb-0 font-monospace">{user.username}</h2>
          {user.isDisabled && <span className="badge text-bg-danger">Disabled</span>}
        </div>
        <button type="button" className="btn btn-sm btn-outline-secondary" onClick={onClose}>
          Close
        </button>
      </div>

      <div className="card-body">
        <dl className="row small mb-4">
          <dt className="col-sm-3 text-body-secondary fw-normal">Name</dt>
          <dd className="col-sm-9">{user.displayName ?? '—'}</dd>
          <dt className="col-sm-3 text-body-secondary fw-normal">Email</dt>
          <dd className="col-sm-9">{user.email ?? '—'}</dd>
          <dt className="col-sm-3 text-body-secondary fw-normal">Last signed in</dt>
          <dd className="col-sm-9">{formatDate(user.lastLoginAtUtc)}</dd>
          {user.isDisabled && (
            <>
              <dt className="col-sm-3 text-body-secondary fw-normal">Disabled</dt>
              <dd className="col-sm-9 mb-0">
                {user.disabledAtUtc ? formatDate(user.disabledAtUtc) : '—'}
                {user.disabledBy && ` by ${user.disabledBy}`}
              </dd>
            </>
          )}
        </dl>

        <section className="mb-4">
          <h3 className="h6">Account</h3>
          {user.isDisabled ? (
            <p className="small text-body-secondary">
              This account cannot sign in, and its key page returns an empty document — the same answer a name nobody
              has registered gets. Its keys are kept and come back if the account is re-enabled.
            </p>
          ) : (
            <p className="small text-body-secondary">
              Disabling stops this account signing in and empties its key page, including every alias, without
              deleting anything.
            </p>
          )}
          <button
            type="button"
            className={`btn btn-sm ${user.isDisabled ? 'btn-outline-success' : 'btn-outline-danger'}`}
            disabled={busy || (isSelf && !user.isDisabled)}
            onClick={() => onSetDisabled(!user.isDisabled)}
          >
            {user.isDisabled ? 'Re-enable account' : 'Disable account'}
          </button>
          {isSelf && !user.isDisabled && (
            <div className="form-text">You cannot disable your own account.</div>
          )}
        </section>

        <section className="mb-4">
          <h3 className="h6">Aliases</h3>
          <p className="small text-body-secondary">
            Each alias publishes this account's keys under a second name, so a host that knows the person by another
            login still resolves to the same keys.
          </p>

          {user.aliases.length > 0 && (
            <ul className="list-group list-group-flush mb-3">
              {user.aliases.map((item) => (
                <li
                  key={item.alias}
                  className="list-group-item px-0 d-flex flex-wrap justify-content-between align-items-center gap-2"
                >
                  <span className="font-monospace">{item.alias}</span>
                  <button
                    type="button"
                    className="btn btn-sm btn-outline-danger"
                    disabled={busy}
                    onClick={() => onRemoveAlias(item.alias)}
                  >
                    Remove
                  </button>
                </li>
              ))}
            </ul>
          )}

          <form className="input-group input-group-sm" onSubmit={handleAddAlias}>
            <input
              className="form-control font-monospace"
              placeholder="bca"
              aria-label={`New alias for ${user.username}`}
              maxLength={64}
              value={alias}
              onChange={(e) => setAlias(e.target.value)}
            />
            <button type="submit" className="btn btn-outline-primary" disabled={busy || alias.trim() === ''}>
              Add alias
            </button>
          </form>
          <div className="form-text">Letters, digits, dot, underscore or hyphen.</div>
        </section>

        <section>
          <h3 className="h6 d-flex align-items-center gap-2">
            Keys <span className="badge text-bg-secondary">{keys.length}</span>
          </h3>
          <p className="small text-body-secondary">
            You can look at and remove these. Only the account holder can add a key or change one, so every key on
            file stays something its owner put there.
          </p>

          {keys.length === 0 ? (
            <p className="small text-body-secondary mb-0">This account has no keys.</p>
          ) : (
            <ul className="list-group list-group-flush">
              {keys.map((key) => (
                <li key={key.id} className="list-group-item px-0 py-3">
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
                    <button
                      type="button"
                      className="btn btn-sm btn-outline-danger"
                      disabled={busy}
                      onClick={() => onDeleteKey(key)}
                    >
                      Remove
                    </button>
                  </div>

                  <details className="mt-2">
                    <summary className="small text-body-secondary">Show key</summary>
                    <pre className="mt-2 mb-0 p-2 bg-body-tertiary border rounded key-line text-wrap">
                      {key.publicKey}
                    </pre>
                  </details>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </div>
  );
}

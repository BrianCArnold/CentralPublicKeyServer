import { useEffect, useState } from 'react';
import { type UserAlias } from '../types';

interface Props {
  url: string;
  enabledKeyCount: number;
  aliases: UserAlias[];
}

export default function PublicUrlCard({ url, enabledKeyCount, aliases }: Props) {
  const [copied, setCopied] = useState<string | null>(null);

  useEffect(() => {
    if (copied === null) {
      return;
    }

    const timer = window.setTimeout(() => setCopied(null), 2000);
    return () => window.clearTimeout(timer);
  }, [copied]);

  async function copy(value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(value);
    } catch {
      // Clipboard access is refused on insecure origins and in some browsers; the URL is
      // selectable in the field either way, so there is nothing useful to say here.
    }
  }

  return (
    <div className="card shadow-sm mb-4">
      <div className="card-header bg-body-tertiary">
        <h2 className="h6 mb-0">Your public key page</h2>
      </div>
      <div className="card-body">
        <p className="text-body-secondary small">
          Anyone can fetch this address. It returns your enabled keys as plain text, one key per line, ready to use as
          an <code>authorized_keys</code> file.
        </p>

        <div className="input-group mb-2">
          <input className="form-control font-monospace key-line" readOnly value={url} aria-label="Public key URL" />
          <button type="button" className="btn btn-outline-secondary" onClick={() => copy(url)}>
            {copied === url ? 'Copied' : 'Copy'}
          </button>
          <a className="btn btn-outline-secondary" href={url} target="_blank" rel="noreferrer">
            Open
          </a>
        </div>

        {enabledKeyCount === 0 ? (
          <p className="small text-warning-emphasis mb-0">No keys are enabled, so this page is currently empty.</p>
        ) : (
          <p className="small text-body-secondary mb-0">
            Publishing {enabledKeyCount} {enabledKeyCount === 1 ? 'key' : 'keys'}.
          </p>
        )}

        {aliases.length > 0 && (
          <div className="mt-4">
            <h3 className="h6 mb-1">Also published at</h3>
            <p className="small text-body-secondary">
              The same keys are served under {aliases.length === 1 ? 'this other name' : 'these other names'}, for
              hosts where your account goes by something else. Aliases are set by an administrator; ask one if you need
              a change.
            </p>
            <ul className="list-group list-group-flush">
              {aliases.map((alias) => (
                <li
                  key={alias.alias}
                  className="list-group-item px-0 d-flex flex-wrap justify-content-between align-items-center gap-2"
                >
                  <span className="font-monospace">{alias.alias}</span>
                  <span className="d-flex align-items-center gap-2">
                    <span className="small text-body-secondary font-monospace key-line d-none d-md-inline">
                      {alias.publicKeysUrl}
                    </span>
                    <button
                      type="button"
                      className="btn btn-sm btn-outline-secondary"
                      onClick={() => copy(alias.publicKeysUrl)}
                    >
                      {copied === alias.publicKeysUrl ? 'Copied' : 'Copy'}
                    </button>
                  </span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </div>
  );
}

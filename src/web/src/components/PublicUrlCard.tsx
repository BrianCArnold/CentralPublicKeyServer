import { useEffect, useState } from 'react';

interface Props {
  url: string;
  enabledKeyCount: number;
}

export default function PublicUrlCard({ url, enabledKeyCount }: Props) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) {
      return;
    }

    const timer = window.setTimeout(() => setCopied(false), 2000);
    return () => window.clearTimeout(timer);
  }, [copied]);

  async function copy() {
    try {
      await navigator.clipboard.writeText(url);
      setCopied(true);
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
          <button type="button" className="btn btn-outline-secondary" onClick={copy}>
            {copied ? 'Copied' : 'Copy'}
          </button>
          <a className="btn btn-outline-secondary" href={url} target="_blank" rel="noreferrer">
            Open
          </a>
        </div>

        {enabledKeyCount === 0 ? (
          <p className="small text-warning-emphasis mb-0">
            No keys are enabled, so this page is currently empty.
          </p>
        ) : (
          <p className="small text-body-secondary mb-0">
            Publishing {enabledKeyCount} {enabledKeyCount === 1 ? 'key' : 'keys'}.
          </p>
        )}
      </div>
    </div>
  );
}

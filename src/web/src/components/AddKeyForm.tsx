import { useEffect, useRef, useState, type DragEvent, type FormEvent } from 'react';
import { api } from '../api';
import { ApiError, type SshKey } from '../types';

interface Props {
  onAdded: (key: SshKey) => void;
}

const PLACEHOLDER = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... you@workstation';

/** A .pub file is one short line. Anything far larger is not one, so do not read it. */
const MAX_PUB_FILE_BYTES = 64 * 1024;

/** Matches the server's limit on the label column. */
const MAX_LABEL_LENGTH = 100;

/**
 * The first line of a .pub file that carries a key, ignoring blank and commented lines.
 */
function firstKeyLine(text: string): string {
  const lines = text.split(/\r?\n/).map((line) => line.trim());
  return lines.find((line) => line !== '' && !line.startsWith('#')) ?? '';
}

/**
 * The trailing comment of an OpenSSH public key line, such as `you@workstation`.
 * Comments may contain spaces, so everything after the base64 body is the comment.
 */
function commentOf(keyLine: string): string | null {
  const parts = keyLine.split(/\s+/);
  if (parts.length < 3) {
    return null;
  }

  const comment = parts.slice(2).join(' ').trim();
  return comment === '' ? null : comment;
}

export default function AddKeyForm({ onAdded }: Props) {
  const [name, setName] = useState('');
  const [publicKey, setPublicKey] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [dragActive, setDragActive] = useState(false);

  // dragenter/dragleave also fire for children of the drop zone, so count them rather than
  // toggling on each one; otherwise moving over the textarea clears the highlight.
  const dragDepth = useRef(0);

  // Without this, a file dropped slightly outside the drop zone makes the browser navigate to
  // it, which throws away whatever the user had already typed into the form.
  useEffect(() => {
    function swallow(event: globalThis.DragEvent) {
      if (event.dataTransfer?.types.includes('Files')) {
        event.preventDefault();
      }
    }

    window.addEventListener('dragover', swallow);
    window.addEventListener('drop', swallow);
    return () => {
      window.removeEventListener('dragover', swallow);
      window.removeEventListener('drop', swallow);
    };
  }, []);

  async function acceptFile(file: File) {
    setError(null);

    if (file.size > MAX_PUB_FILE_BYTES) {
      setError('That file is too large to be a .pub file.');
      return;
    }

    let text: string;
    try {
      text = await file.text();
    } catch {
      setError('That file could not be read.');
      return;
    }

    if (text.toUpperCase().includes('PRIVATE KEY')) {
      setError('That is a private key. Never share it. Drop the matching .pub file instead.');
      return;
    }

    const keyLine = firstKeyLine(text);
    if (keyLine === '') {
      setError('That file is empty.');
      return;
    }

    setPublicKey(keyLine);

    // Only fill in a label the user has not written themselves; they can still edit what lands
    // there before submitting.
    const comment = commentOf(keyLine);
    if (comment !== null && name.trim() === '') {
      setName(comment.slice(0, MAX_LABEL_LENGTH));
    }
  }

  function handleDragEnter(event: DragEvent<HTMLDivElement>) {
    if (!event.dataTransfer.types.includes('Files')) {
      return;
    }

    event.preventDefault();
    dragDepth.current += 1;
    setDragActive(true);
  }

  function handleDragOver(event: DragEvent<HTMLDivElement>) {
    if (!event.dataTransfer.types.includes('Files')) {
      return;
    }

    event.preventDefault();
    event.dataTransfer.dropEffect = 'copy';
  }

  function handleDragLeave() {
    dragDepth.current = Math.max(0, dragDepth.current - 1);
    if (dragDepth.current === 0) {
      setDragActive(false);
    }
  }

  function handleDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    dragDepth.current = 0;
    setDragActive(false);

    const file = event.dataTransfer.files[0];
    if (file) {
      void acceptFile(file);
    }
  }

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
              maxLength={MAX_LABEL_LENGTH}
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
            <div
              className={`drop-zone${dragActive ? ' drop-zone-active' : ''}`}
              data-drop-hint="Drop a .pub file"
              onDragEnter={handleDragEnter}
              onDragOver={handleDragOver}
              onDragLeave={handleDragLeave}
              onDrop={handleDrop}
            >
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
            </div>
            <div className="form-text">
              Paste the contents of a <code>.pub</code> file, such as <code>~/.ssh/id_ed25519.pub</code>, or drag the
              file onto the box above. Never paste a private key.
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

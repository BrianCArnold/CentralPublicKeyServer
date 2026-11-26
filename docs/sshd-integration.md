# Using the published keys on a server

Each user's keys are served at `https://<domain>/keys/<username>` as a plain text file, one key
per line, in exactly the format `sshd` expects for `authorized_keys`.

## Option 1: AuthorizedKeysCommand (recommended)

`sshd` can fetch keys at login time, so a revoked key stops working immediately rather than at
the next sync.

Create `/usr/local/sbin/fetch-ssh-keys`:

```sh
#!/bin/sh
# Fetches the given user's published keys. Prints nothing on failure, which makes sshd fall
# back to any local authorized_keys file rather than locking everyone out.
set -eu
exec curl --fail --silent --show-error --max-time 5 \
    "https://keys.example.com/keys/$1"
```

```sh
chown root:root /usr/local/sbin/fetch-ssh-keys
chmod 0755 /usr/local/sbin/fetch-ssh-keys
```

Then in `/etc/ssh/sshd_config`:

```
AuthorizedKeysCommand /usr/local/sbin/fetch-ssh-keys %u
AuthorizedKeysCommandUser nobody
```

`sshd` requires the command and every directory above it to be owned by root and not writable by
anyone else, or it refuses to run it.

Reload and check:

```sh
sshd -t && systemctl reload sshd
```

Two things are worth deciding before rolling this out:

- **Reachability.** If the key server is unreachable the command prints nothing and the login
  falls back to the local `authorized_keys` file. Keep a break-glass key in the local file on at
  least one administrative account.
- **Caching.** The endpoint sends `Cache-Control: no-store` so that removing a key takes effect
  at once. If you put a CDN or caching proxy in front of it, you are choosing to delay
  revocation by however long that cache lives.

## Option 2: Periodic pull

Where `AuthorizedKeysCommand` is not an option, fetch on a timer:

```sh
#!/bin/sh
set -eu
user="$1"
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT

curl --fail --silent --show-error --max-time 10 "https://keys.example.com/keys/$user" -o "$tmp"

# Only replace the live file once the download has succeeded, so a failed fetch never empties it.
install -o "$user" -g "$user" -m 0600 "$tmp" "$(getent passwd "$user" | cut -d: -f6)/.ssh/authorized_keys"
```

Note the trade-off: between runs, a key removed on the site still works on the server.

## Checking what a user is publishing

```sh
curl https://keys.example.com/keys/alice
curl -s https://keys.example.com/keys/alice | ssh-keygen -lf -
```

The second command prints the fingerprint of each published key, which is what you would compare
against the fingerprints shown on the user's page.

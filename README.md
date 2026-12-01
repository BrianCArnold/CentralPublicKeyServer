# Central Public Key Server

A small self-service site where people sign in with their domain account and publish their SSH
public keys. Each user's keys are then served at `https://<domain>/keys/<username>` as a plain
text file, one key per line, ready for an SSH server to use as `authorized_keys`.

- **Backend** — ASP.NET Core 10 minimal API
- **Frontend** — React 18 + Vite, styled with stock Bootstrap 5 in its dark theme
- **Database** — MariaDB via EF Core (Pomelo provider)
- **Authentication** — LDAP / Active Directory bind; no passwords are stored by this application

## How it works

1. A user signs in. The application binds to the directory as that user; a successful bind is the
   whole proof. A row is created locally on first sign-in to hold their keys, and their display
   name and email are refreshed from the directory on each sign-in.
2. The user pastes public keys. Each one is decoded and checked before it is stored.
3. `GET /keys/<username>` returns that user's enabled keys as `text/plain`.

Only the last step is public. Everything else requires a session.

Administrators can additionally look at and remove anyone's keys, disable an account, and give
an account extra names its keys are also published under. Who is an administrator comes from
configuration and the directory alone — see [Administration](#administration).

## Running it locally

You need the .NET 10 SDK, Node 20+, and Docker.

```sh
# MariaDB, plus a throwaway directory holding the test accounts
docker compose up -d mariadb
docker compose --profile dev-ldap up -d openldap

# Front end
cd src/web && npm install && npm run build && cd ../..

# API (applies migrations on startup in Development)
dotnet run --project src/CentralPublicKeyServer.Api
```

Open <http://localhost:5080> and sign in as `alice` / `alicepass` (or `bob` / `bobpass`). Those
accounts come from `dev/ldap/seed.ldif`, and `EXAMPLE\alice`, `alice@EXAMPLE` and
`alice@example.org` all work too. `alice` is an administrator by being a member of
`cn=key-admins`, which `appsettings.Development.json` names in `Ldap:AdminGroupDn`.

The directory is OpenLDAP, but the accounts in it are shaped like Active Directory ones —
`objectClass: user`, `sAMAccountName`, `userPrincipalName`, `objectCategory` — because every
production deployment is AD or AD compatible. `dev/ldap/config` adds those attributes to
OpenLDAP and switches on the memberof overlay, so development runs the same filters and the same
group lookups production does instead of an OpenLDAP-shaped variant of them. The two AD
behaviours it cannot reproduce are nested group matching, which needs AD's
`LDAP_MATCHING_RULE_IN_CHAIN`, and a real DN-valued `objectCategory`.

There is a third account, `carol`, that exists only in the directory. She is there to be the
thing the alias check has to catch: try adding `carol` as an alias on `alice` and it is refused,
because a name belonging to somebody in the directory cannot be handed to somebody else.

If something else on your machine already uses port 3306:

```sh
MARIADB_PORT=3307 docker compose up -d mariadb
ConnectionStrings__Default="Server=localhost;Port=3307;Database=cpks;User Id=cpks;Password=cpks;" \
  dotnet run --project src/CentralPublicKeyServer.Api
```

### Working on the front end

`npm run dev` starts Vite on port 5173 and proxies `/api` and `/keys` to the API on port 5080, so
run both side by side. `npm run build` writes into the API's `wwwroot`, which is how a single
process serves the app in production.

### Tests

```sh
dotnet test
```

The key parser is tested against real `ssh-keygen` output, including a check that the fingerprints
it computes match the ones `ssh-keygen -l` reports.

## Configuration

Settings come from `appsettings.json`, environment variables (`App__PublicBaseUrl`,
`Ldap__Host`, and so on), or user secrets. **Do not put directory credentials in
`appsettings.json`** — use environment variables or a secret store.

### `Ldap`

| Setting | Meaning |
| --- | --- |
| `Host`, `Port` | Directory server. 636 for LDAPS, 389 for StartTLS or plain. |
| `UseSsl` / `UseStartTls` | Encrypt the connection. Set one, not both. |
| `AllowPlaintextConnection` | Permits an unencrypted bind. The application refuses to start without it when neither TLS option is on, because a bind sends the user's password. |
| `ValidateServerCertificate` | Leave on. Turning it off makes the bind interceptable. |
| `SearchBase` | Where user searches start, e.g. `DC=corp,DC=example,DC=com`. |
| `NetBiosDomain` | The short domain name, e.g. `CORP`. Required to accept `CORP\alice` and `alice@CORP`. |
| `DomainName` | The DNS domain, e.g. `corp.example.com`. Required to accept `alice@corp.example.com`. |
| `AdditionalUpnSuffixes` | Further UPN suffixes the forest issues, for people who sign in as `alice@example.org` while the domain is `corp.example.com`. |
| `UserFilter` | Finds the account by its account name. `{username}` is replaced with the escaped name. |
| `UserPrincipalNameFilter` | Finds the account by UPN, used when the name was typed as one. `{username}` is replaced with the whole escaped UPN. |
| `LookupBindDn` / `LookupBindPassword` | Read-only account used to find the user's DN before binding as them, and to check new aliases against the directory. Leave empty to use `BindDnFormat` instead, at the cost of being unable to add aliases. |
| `BindDnFormat` | Used when there is no lookup account. `{upn}`, `{domain}` and `{username}` are substituted, so `{upn}`, `{domain}\{username}` and a DN template all work. |
| `RequiredGroupDn` | Optional group the user must belong to. Full DN. |
| `AdminGroupDn` | Optional group whose members are administrators of this application. Full DN, read at sign-in. |
| `UseNestedGroupMatching` | Uses AD's `LDAP_MATCHING_RULE_IN_CHAIN` so nested groups count. Turn off for OpenLDAP. |
| `UsernameAttribute` | The attribute whose value becomes the name in the public URL. `sAMAccountName` on AD. |

A typical Active Directory setup, which is close to the shipped defaults:

```sh
Ldap__Host=dc01.corp.example.com
Ldap__Port=636
Ldap__UseSsl=true
Ldap__SearchBase="DC=corp,DC=example,DC=com"
Ldap__NetBiosDomain=CORP
Ldap__DomainName=corp.example.com
Ldap__LookupBindDn="CN=svc-cpks,OU=Service Accounts,DC=corp,DC=example,DC=com"
Ldap__LookupBindPassword=...
Ldap__RequiredGroupDn="CN=SSH Users,OU=Groups,DC=corp,DC=example,DC=com"
```

### Login names

An account answers to every name Active Directory knows it by. All four of these sign in as the
same person, and all four work as `/keys/...` addresses:

| Form | Example | Matched on |
| --- | --- | --- |
| Account name | `alice` | `sAMAccountName` |
| Down-level logon name | `CORP\alice` | `sAMAccountName` |
| NetBIOS domain after the @ | `alice@CORP` | `sAMAccountName` |
| User principal name | `alice@corp.example.com` | `userPrincipalName` |

The last one is matched on its own attribute rather than having the prefix compared against
`sAMAccountName`, because the two need not be equal: an account whose UPN is
`alice.anderson@corp.example.com` but whose account name is `aanderson` would otherwise either
fail to resolve or, worse, resolve to a different person called `alice.anderson`.

A name qualified with a domain that is not configured is refused rather than having its domain
ignored, so `alice@somewhere-else.example` is not a way to sign in as `alice` here. That also
means a deployment with neither `NetBiosDomain` nor `DomainName` set accepts only bare account
names.

Whichever form is typed, the directory's own `sAMAccountName` is what gets stored and what
appears in the public URL, so one account always has one key page. In a URL the backslash should
be written `%5C` — `curl` and sshd send a raw one happily, but some HTTP clients, `System.Uri`
among them, rewrite it to a forward slash before the request leaves.

### `App`

| Setting | Default | Meaning |
| --- | --- | --- |
| `PublicBaseUrl` | request host | The base URL shown to users for their key page. Set this when behind a proxy. |
| `RequireHttps` | `true` | Redirects HTTP, sends HSTS, and marks cookies `Secure`. See the deployment note below. |
| `TrustProxyHeaders` | `false` | Honour `X-Forwarded-For` / `X-Forwarded-Proto`. Only enable when the app is reachable solely through your proxy. |
| `SessionLifetimeMinutes` | `480` | Sliding session lifetime. |
| `MaxKeysPerUser` | `25` | |
| `LoginAttemptsPerMinute` | `10` | Per client address. |
| `VerifyAccountsInDirectory` | `true` | Publish a name's keys only while the directory still holds an account under it. Needs `Ldap:LookupBindDn`; the app refuses to start if this is on without one. |
| `DirectoryCheckRefreshMinutes` | `30` | How long a confirmed answer is served before being renewed in the background. |
| `DirectoryCheckExpiryMinutes` | `60` | How long a confirmed answer stays usable at all. Past this, an unconfirmed name gets an empty key file. |
| `DirectoryCheckRetrySeconds` | `60` | How long to wait before asking the directory about a name again after a failed lookup. |
| `AllowGitHubImport` | `true` | Whether users may copy keys from a GitHub account. Set `false` and the endpoint refuses before fetching anything, and the key page stops offering it. |
| `ImportsPerMinute` | `6` | GitHub imports per signed-in account. Each one makes this server fetch a page elsewhere. |
| `AllowedKeyTypes` | Ed25519, ECDSA, RSA | Algorithms accepted on upload. `ssh-dss` is absent deliberately. |
| `MinimumRsaKeySizeBits` | `2048` | |
| `ApplyMigrationsAtStartup` | `false` | Convenient in containers; prefer running migrations deliberately elsewhere. |
| `Administrators` | empty | Login names granted administrative access. This is how the first administrator exists. |

### `Ssh`

The endpoint that makes `ssh-copy-id` work; see [Copying a key in with ssh-copy-id](#copying-a-key-in-with-ssh-copy-id).

| Setting | Default | Meaning |
| --- | --- | --- |
| `Enabled` | `false` | Off until set, because it opens a port. |
| `Port` | `2222` | |
| `ListenAddress` | `0.0.0.0` | |
| `HostKeyPath` | empty | Where the server's own key lives. Put it on storage that outlives the container; empty means a throwaway key and a warning in the log. |
| `SessionTimeoutSeconds` | `60` | How long one connection may last. Copying a key takes under a second. |
| `MaxConcurrentSessions` | `16` | Connections handled at once. |
| `MaxAuthenticationAttempts` | `6` | Sign-in attempts within one connection. |

### Database

```sh
ConnectionStrings__Default="Server=db;Port=3306;Database=cpks;User Id=cpks;Password=...;"
Database__ServerVersion="11.4.0-mariadb"
```

`ServerVersion` is pinned rather than auto-detected so the application still starts when the
database is slow to come up. Set it to match your server.

Migrations are not applied automatically unless you ask for it:

```sh
dotnet ef database update --project src/CentralPublicKeyServer.Api
```

## Deploying

```sh
docker compose --profile app up -d --build
```

Put a TLS-terminating reverse proxy in front of the container. The compose file sets
`App__RequireHttps=false` because the proxy handles TLS and talks to the container over plain
HTTP; set `REQUIRE_HTTPS=true` if the application terminates TLS itself. With
`App__TrustProxyHeaders=true` the app reads `X-Forwarded-Proto`, so make sure your proxy sets it
and that the container is not reachable directly.

See [docs/sshd-integration.md](docs/sshd-integration.md) for wiring the published keys into
`sshd`.

## API

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/keys/{username}` | none | The published keys, as `text/plain` |
| `POST` | `/api/auth/login` | none | Sign in against the directory |
| `POST` | `/api/auth/logout` | session | Sign out |
| `GET` | `/api/auth/me` | session | The current user |
| `GET` | `/api/keys` | session | The caller's keys |
| `POST` | `/api/keys` | session | Add a key |
| `POST` | `/api/keys/import/github` | session | Import the keys a GitHub account publishes |
| `PATCH` | `/api/keys/{id}` | session | Rename, enable or disable a key |
| `DELETE` | `/api/keys/{id}` | session | Remove a key |
| `GET` | `/api/admin/users` | admin | Every account, with key counts and aliases. `?query=` filters |
| `GET` | `/api/admin/users/{username}` | admin | One account and its keys |
| `PATCH` | `/api/admin/users/{username}` | admin | Disable or re-enable the account |
| `DELETE` | `/api/admin/users/{username}/keys/{id}` | admin | Remove one of their keys |
| `POST` | `/api/admin/users/{username}/aliases` | admin | Add an alias |
| `DELETE` | `/api/admin/users/{username}/aliases/{alias}` | admin | Remove an alias |
| `GET` | `/healthz` | none | Liveness, including a database check |

State-changing `/api` calls require the anti-forgery token: the server sets it in a readable
`XSRF-TOKEN` cookie and expects it back in the `X-XSRF-TOKEN` header.

## Administration

An administrator can look at and delete anyone's keys, disable an account, and manage aliases.
There is deliberately no way to **add** a key to someone else's account: a key the account holder
did not put there is a credential nobody can account for.

Administrative access is granted in two places and nowhere else:

```sh
App__Administrators__0=brian.arnold          # one name per index
Ldap__AdminGroupDn="CN=Key Admins,OU=Groups,DC=corp,DC=example,DC=com"
```

Both are read at sign-in and written into the session cookie as a role claim. Nothing this
application stores can grant the role, so there is no row an attacker who reaches the database
could edit to promote an account, and no endpoint that hands it out. Taking someone's access
away means changing the configuration or the group and waiting for their session to end.

`AdminGroupDn` must be the group's full DN, because the check is a `(memberOf=<that DN>)`
search. Active Directory maintains `memberOf` itself; OpenLDAP needs the memberof overlay,
which the development directory turns on in `dev/ldap/config`.

Take care setting `App__Administrators__0` from an environment variable. Environment variables
outrank `appsettings*.json` and configuration arrays merge by index, so wiring index 0 to a
variable that turns out to be unset replaces the first configured administrator with an empty
string and empties the list, with nothing in the log to say so. Name administrators in a
settings file, or set the variable unconditionally.

In development alice is an administrator purely through `cn=key-admins`; `App:Administrators`
is empty. Add someone to that group in `dev/ldap/seed.ldif` and recreate the directory
(`docker compose down -v`) to give them the role, since the seed and the overlay are only
applied when the openldap volume is created.

The whole `/api/admin` group sits behind one authorization policy applied to the route group
rather than a check inside each handler, so an endpoint added later cannot be left unguarded by
omission. Ordinary users' own endpoints are unchanged: they filter on the signed-in user's id, so
a key id belonging to someone else is a 404 there whoever asks.

### Disabling an account

A disabled account cannot sign in, and an open session it already had is refused on the next API
call rather than lasting out the cookie. Its key page returns `200` with an empty body — the same
answer a name nobody has ever registered gets — so disabling someone does not announce that they
were ever here. Nothing is deleted: re-enabling the account brings its keys back exactly as they
were.

### Keys follow the directory

A name's keys are published only while the directory still holds an account under it. Delete or
rename somebody in Active Directory and their key page goes empty on its own, without anyone
having to remember to come here and tidy up — which is exactly the housekeeping that gets
forgotten about a leaver, and the one time it matters most.

The check runs on the key page itself, which is fetched by an SSH server on every login attempt.
Asking a domain controller that often would be rude to it and would make every SSH login in the
estate depend on it being up, so the answer is remembered in memory:

- **Under 30 minutes old** — served straight from memory.
- **30 to 60 minutes** — still served from memory, with a refresh started in the background. The
  caller never waits for it. This window is what absorbs an outage: the answer is renewed half an
  hour before it runs out, so the directory can be away for that long with nobody noticing.
- **Over 60 minutes** — stale. The directory has to answer before anything is published, and if
  it cannot be reached the key page returns an empty file.

A failed lookup is remembered too, for `DirectoryCheckRetrySeconds`. Without that, a domain
controller that is down would be handed one doomed connection per SSH login attempt, each
sitting out the full connection timeout while somebody waits to log in.

Each request says on stdout which of those it took, so the cache can be watched working rather
than guessed at:

```
Keys for alice: nothing usable in memory, waiting for the directory to answer.
Keys for alice: directory answered Present after 00:00:00.0103967.
Keys for alice: Present from memory, confirmed 00:00:01.0667698 ago.
Keys for alice: Present from memory, confirmed 00:01:14.8104921 ago; refreshing from the directory in the background.
Keys for alice: background refresh finished, directory says Present.
Keys for alice: not confirmed, and the directory was last asked 00:00:00.0228453 ago; holding off until the retry interval passes rather than asking again.
```

That is one line per key fetch, which on a busy estate is one line per SSH login attempt. Turn
it down without quieting anything else by setting the category on its own:

```json
"Logging": { "LogLevel": { "CentralPublicKeyServer.Api.Ldap.DirectoryAccountCache": "Warning" } }
```

At `Warning` the routine lines go but the ones that matter stay: a name that could not be
confirmed, and a background refresh that failed.

All three periods are configurable, and the whole check can be turned off with
`App:VerifyAccountsInDirectory=false`. The cache is in memory and not in the database on
purpose: it is a copy of somebody else's state, and a restart should go and ask again rather
than carry a stale answer across.

Two consequences worth being clear about. A deleted account can keep publishing for up to the
expiry period, so this bounds the exposure rather than removing it — pair it with revoking the
keys if that matters. And it is the account's own name that gets looked up, never an alias: an
alias is a name this application invented and the directory has never heard of it.

### Copying a key in with ssh-copy-id

There is a small SSH endpoint so that the usual way of installing a key works here too:

```sh
ssh-copy-id -p 2222 alice@keys.example.com
```

Sign in with the directory password, and the keys `ssh-copy-id` sends are added to that
account. Piping one in by hand works the same way:

```sh
cat ~/.ssh/id_ed25519.pub | ssh -p 2222 alice@keys.example.com
```

It is off until `Ssh:Enabled` is set, because it opens a port.

**It is not a shell server and it runs nothing.** `ssh-copy-id` sends a short shell script to
append to `~/.ssh/authorized_keys`; this end reads that request, ignores the script entirely,
and treats whatever arrives on standard input as an authorized_keys file. Every line then goes
through the same parser, the same `MaxKeysPerUser` limit and the same duplicate check as a key
pasted into the web page, so arriving this way is not a route around anything. Signing in uses
the same code path as the web form, so a disabled account is refused here too.

The server speaks one set of algorithms — `ecdh-sha2-nistp256`, an `ecdsa-sha2-nistp256` host
key, `aes256-ctr` and `hmac-sha2-256-etm@openssh.com`, with strict key exchange — each of which
is in a current OpenSSH client's defaults and each of which is something .NET provides. There
are no home-made primitives; what is written here is the SSH-shaped plumbing around them. It is
deliberately a small implementation: public key authentication, port forwarding, subsystems,
pty allocation and rekeying are all absent, and anything it does not understand ends the
connection rather than being guessed at.

`Ssh:HostKeyPath` wants to be on storage that outlives the container — the compose file puts it
on a volume. Clients remember a host key and warn loudly when it changes, so one regenerated on
every restart would greet everybody with the warning that normally means an interception, and
teach them to ignore it. Leaving the path empty generates a throwaway key and says so in the log.

One consequence of there being no public key authentication: `ssh-copy-id` normally logs in with
each key first to see which are already installed, cannot do that here, and so sends them all
every time. The duplicate check means running it twice is harmless — the second run reports the
keys as already present and changes nothing.

### Importing from GitHub

GitHub publishes the public keys of any account at `https://github.com/<username>.keys`, and the
key page can copy them onto your account in one step rather than having you paste each one. It
is the same document anybody could open in a browser: nothing here signs in to GitHub, carries a
token, or reads anything private.

You import onto **your own** account and no other. There is deliberately no administrative
version of this, for the same reason administrators cannot add keys by hand — a key that its
owner did not put there is a credential nobody can account for, and "it came from a GitHub
account with a similar name" is exactly the sort of thing that goes unnoticed.

Every key goes through the same parse and the same rules as a pasted one, so an import is never
a way in for something the add form would reject. Keys that cannot be taken are reported
individually instead of failing the whole import: an account with one ancient 1024-bit RSA key
alongside modern ones should still be able to bring the modern ones over. Keys already on the
account are skipped rather than duplicated, so running an import twice is harmless.

Imported keys are labelled `GitHub <username>` and carry `github.com/<username>` as their
comment, which follows them into the published `authorized_keys` line — so a key's origin is
visible on the server that trusts it, not just here.

The whole feature can be turned off with `App:AllowGitHubImport=false` — worth doing on a
deployment that should make no outbound requests at all, or where keys are expected to come from
a machine the person controls rather than an account on a service outside the organisation. The
endpoint then refuses with a 403 before fetching anything, and the key page stops offering it,
so the switch is both the control and what users see.

The username is checked against GitHub's own naming rules before any request is made. That is a
security control rather than a courtesy: the value is appended to a URL this server then
fetches, so anything containing a slash, dot, colon or percent escape is refused outright. For
the same reason redirects are followed by hand and only when they stay on `github.com`, and
imports are rate limited per account (`App:ImportsPerMinute`, default 6).

### Aliases

An alias publishes an account's keys under a second name, for hosts where the same person has a
different login — `brian.arnold` in the directory, `bca` on a handful of machines. The alias URL
serves the identical file.

Aliases are administered, never self-served, because the name in that URL is the thing an SSH
server trusts: letting people claim arbitrary names would let one user publish keys under a name
another user's servers already honour. An alias cannot take a name that is already an account or
another alias, and a real username always wins over an alias when both could match, so an account
can never be shadowed. Users can see their own aliases on their page but have no way to change
them.

A new alias is also checked against the directory, not just against the accounts here. This
application only has a row for somebody once they have signed in, and most of a domain never
has, so the local tables alone would happily let an alias take the name of a real person who has
simply not visited yet — publishing one person's keys at another person's address until the day
the real owner signs in and finds their page occupied. The check matches the name against both
`sAMAccountName` and the UPN prefix, since either is a name that account answers to.

That lookup needs `LookupBindDn`, and when it cannot be made — no lookup account configured, or
the directory not answering — adding an alias is refused rather than allowed through unchecked.
Aliases are rare and deliberate; an unnoticed collision is neither.

## Notes on the choices made

**Uploaded keys are parsed, not just pattern-matched.** The base64 body is decoded and the
algorithm name inside the blob must match the one on the line, so a key cannot claim to be
something it is not. RSA keys below `MinimumRsaKeySizeBits` are refused, as is anything outside
`AllowedKeyTypes`.

**`authorized_keys` option fields are refused.** A line such as
`command="..." ssh-rsa AAAA...` is rejected rather than stored, because the published file is
consumed as an `authorized_keys` file and options in it would be honoured by the SSH server.
Comments are reduced to a single line of printable characters for the same reason.

**Pasting a private key is caught and refused** with a message saying so, rather than being
stored as an unparsable blob.

**The public endpoint returns an empty document for an unknown user**, not a 404. That keeps it
from confirming who does and does not have an account, and means a fetch script has one success
case to handle instead of two. It also sends `Cache-Control: no-store`, so removing a key takes
effect on the next login rather than whenever a cache expires.

**Keys can be disabled instead of deleted.** A disabled key stays on record but is left out of
the published file, which is useful when you want to revoke access without losing track of what
the key was.

**Login names are held to `[A-Za-z0-9._-]`.** The same string ends up in an LDAP filter, a
database lookup and a public URL path; one conservative rule covers all three, alongside proper
RFC 4515 escaping of the filter value.

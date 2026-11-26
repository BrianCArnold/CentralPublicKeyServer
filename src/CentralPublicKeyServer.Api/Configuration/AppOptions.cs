using System.ComponentModel.DataAnnotations;

namespace CentralPublicKeyServer.Api.Configuration;

/// <summary>Application level knobs that are not specific to the directory or the database.</summary>
public sealed class AppOptions
{
    public const string SectionName = "App";

    /// <summary>Public base URL of the site, used to show users the URL their keys are served from.</summary>
    public string PublicBaseUrl { get; set; } = string.Empty;

    /// <summary>How long a login session stays valid.</summary>
    [Range(1, 24 * 60)]
    public int SessionLifetimeMinutes { get; set; } = 480;

    /// <summary>Maximum number of keys a single user may register.</summary>
    [Range(1, 1000)]
    public int MaxKeysPerUser { get; set; } = 25;

    /// <summary>
    /// Whether the site is served over HTTPS. When true the application redirects plain HTTP,
    /// sends HSTS, and marks its cookies Secure with the __Host- prefix. Turn it off only when
    /// something in front of this process terminates TLS and talks to it over plain HTTP
    /// without forwarding X-Forwarded-Proto, or for local development.
    /// </summary>
    public bool RequireHttps { get; set; } = true;

    /// <summary>Sign-in attempts allowed per client address per minute.</summary>
    [Range(1, 1000)]
    public int LoginAttemptsPerMinute { get; set; } = 10;

    /// <summary>
    /// Key imports allowed per signed-in account per minute. Each one sends this server to fetch
    /// a page from somewhere else, so it is limited separately from everything else.
    /// </summary>
    [Range(1, 1000)]
    public int ImportsPerMinute { get; set; } = 6;

    /// <summary>
    /// Whether a name's keys are served only while the directory still holds an account under
    /// it. With this on, an account deleted or renamed in the directory stops publishing keys
    /// without anyone having to remember to remove it here as well.
    ///
    /// It needs <c>Ldap:LookupBindDn</c>, because the check happens when nobody is signed in and
    /// there is no user credential to borrow. The application refuses to start if this is on
    /// without one, rather than quietly serving keys it was told to verify.
    /// </summary>
    public bool VerifyAccountsInDirectory { get; set; } = true;

    /// <summary>
    /// How long a confirmed answer is served before it is renewed in the background. Shorter
    /// means a deletion in the directory takes effect sooner; longer means fewer lookups.
    /// </summary>
    [Range(1, 24 * 60)]
    public int DirectoryCheckRefreshMinutes { get; set; } = 30;

    /// <summary>
    /// How long a confirmed answer stays usable at all. Past this the directory has to answer
    /// before any keys are served, so this is the longest a deleted account can keep publishing
    /// and also the longest the directory can be down before key serving stops.
    /// </summary>
    [Range(1, 7 * 24 * 60)]
    public int DirectoryCheckExpiryMinutes { get; set; } = 60;

    /// <summary>
    /// How long to wait before asking the directory about a name again after a failed attempt.
    /// This is what stops an unreachable domain controller being handed one connection per
    /// incoming request, each of which would sit out the connection timeout.
    /// </summary>
    [Range(1, 60 * 60)]
    public int DirectoryCheckRetrySeconds { get; set; } = 60;

    /// <summary>
    /// Whether users may copy keys from a GitHub account onto their own.
    ///
    /// Turning it off is the setting for a deployment where this server should not be making
    /// outbound requests at all, or where keys are expected to come from a machine the person
    /// controls rather than from an account on a service outside the organisation. When off the
    /// endpoint refuses before anything is fetched, and the key page stops offering it.
    /// </summary>
    public bool AllowGitHubImport { get; set; } = true;

    /// <summary>
    /// Honour X-Forwarded-For and X-Forwarded-Proto. Enable only when the application sits
    /// behind a reverse proxy and cannot be reached directly.
    /// </summary>
    public bool TrustProxyHeaders { get; set; }

    /// <summary>Apply pending EF Core migrations at startup. Convenient for containers, off by default.</summary>
    public bool ApplyMigrationsAtStartup { get; set; }

    /// <summary>
    /// Key algorithms accepted on upload. Anything outside this list is rejected, which is how
    /// weak or unwanted algorithms (ssh-dss, short RSA) are kept out of the published files.
    /// </summary>
    public string[] AllowedKeyTypes { get; set; } =
    [
        "ssh-ed25519",
        "sk-ssh-ed25519@openssh.com",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "ssh-rsa",
    ];

    /// <summary>
    /// Login names granted administrative access. Administrators may look at and delete anyone's
    /// keys, disable accounts, and manage aliases.
    ///
    /// This list is the way the first administrator exists: there is deliberately no endpoint
    /// that grants administrative access, so the only way to become one is to be named here or
    /// to be a member of <c>Ldap:AdminGroupDn</c>. Set it from configuration you control, not
    /// from anything the application can write.
    /// </summary>
    public string[] Administrators { get; set; } = [];

    /// <summary>Smallest accepted RSA modulus, in bits.</summary>
    [Range(1024, 16384)]
    public int MinimumRsaKeySizeBits { get; set; } = 2048;
}

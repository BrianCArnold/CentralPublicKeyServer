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

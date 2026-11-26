using System.ComponentModel.DataAnnotations;

namespace CentralPublicKeyServer.Api.Configuration;

/// <summary>
/// Connection and search settings for the Active Directory / LDAP server used to authenticate users.
/// </summary>
public sealed class LdapOptions
{
    public const string SectionName = "Ldap";

    /// <summary>Hostname of the directory server, e.g. "dc01.corp.example.com".</summary>
    [Required(AllowEmptyStrings = false)]
    public string Host { get; set; } = string.Empty;

    /// <summary>636 for LDAPS, 389 for plain LDAP or StartTLS.</summary>
    [Range(1, 65535)]
    public int Port { get; set; } = 636;

    /// <summary>Wrap the whole connection in TLS (LDAPS). Mutually exclusive with <see cref="UseStartTls"/>.</summary>
    public bool UseSsl { get; set; } = true;

    /// <summary>Upgrade a plain connection to TLS with StartTLS. Mutually exclusive with <see cref="UseSsl"/>.</summary>
    public bool UseStartTls { get; set; }

    /// <summary>
    /// Only ever set this to false against a throwaway development directory: it disables
    /// certificate validation and makes the bind trivially interceptable.
    /// </summary>
    public bool ValidateServerCertificate { get; set; } = true;

    /// <summary>
    /// Permits binding over an unencrypted connection. The bind sends the user's password, so
    /// this exists only for local development directories and is refused at startup otherwise.
    /// </summary>
    public bool AllowPlaintextConnection { get; set; }

    public int ConnectionTimeoutSeconds { get; set; } = 10;

    /// <summary>Base DN that user searches start from, e.g. "DC=corp,DC=example,DC=com".</summary>
    [Required(AllowEmptyStrings = false)]
    public string SearchBase { get; set; } = string.Empty;

    /// <summary>
    /// NetBIOS domain name, as used in a down-level logon name such as "CORP\alice". Leave empty
    /// to refuse that form. It is also substituted for "{domain}" in <see cref="BindDnFormat"/>.
    /// </summary>
    public string NetBiosDomain { get; set; } = string.Empty;

    /// <summary>
    /// DNS domain name, which is the usual user principal name suffix: the "corp.example.com" of
    /// "alice@corp.example.com". Leave empty to refuse names qualified that way.
    /// </summary>
    public string DomainName { get; set; } = string.Empty;

    /// <summary>
    /// Further UPN suffixes the forest issues. Active Directory lets a forest publish alternative
    /// suffixes so that people sign in as "alice@example.org" while the domain is
    /// "corp.example.com"; list those here or names using them are refused.
    /// </summary>
    public string[] AdditionalUpnSuffixes { get; set; } = [];

    /// <summary>
    /// Filter used to locate the user account by its sAMAccountName. "{username}" is replaced
    /// with the escaped account name. objectCategory is matched first because it is indexed and
    /// single-valued in AD, which is what makes this the cheap form of the query there.
    /// </summary>
    public string UserFilter { get; set; } =
        "(&(objectCategory=person)(objectClass=user)(sAMAccountName={username}))";

    /// <summary>
    /// Filter used when the login name was typed as a user principal name. "{username}" is
    /// replaced with the escaped, whole UPN.
    ///
    /// This is a separate filter rather than the same one against a different attribute because
    /// a user's UPN prefix need not equal their sAMAccountName: matching "alice@corp.example.com"
    /// on sAMAccountName could find an unrelated account that happens to be called alice.
    /// </summary>
    public string UserPrincipalNameFilter { get; set; } =
        "(&(objectCategory=person)(objectClass=user)(userPrincipalName={username}))";

    /// <summary>
    /// Optional read-only account used to resolve a login name to a DN before binding as the user.
    /// Leave empty to bind directly using <see cref="BindDnFormat"/>.
    /// </summary>
    public string? LookupBindDn { get; set; }

    public string? LookupBindPassword { get; set; }

    /// <summary>
    /// Used when no lookup account is configured. Active Directory accepts a DN, a user principal
    /// name or a down-level logon name as the bind name, so the placeholders are "{upn}" for
    /// "alice@corp.example.com", "{domain}" for the NetBIOS name and "{username}" for the bare
    /// account name: "CORP\\{username}" and "CN={username},OU=Users,DC=corp,DC=example,DC=com"
    /// are both reasonable values.
    /// </summary>
    public string BindDnFormat { get; set; } = "{upn}";

    /// <summary>
    /// Optional DN of a group the user must belong to. Nested groups are honoured on AD
    /// through the LDAP_MATCHING_RULE_IN_CHAIN matching rule.
    /// </summary>
    public string? RequiredGroupDn { get; set; }

    /// <summary>
    /// Optional DN of a group whose members are administrators of this application. Leave empty
    /// to rely solely on <c>App:Administrators</c>. Membership is read at sign-in, so removing
    /// someone from the group takes effect the next time their session is established.
    /// </summary>
    public string? AdminGroupDn { get; set; }

    /// <summary>
    /// Match nested group membership using Active Directory's LDAP_MATCHING_RULE_IN_CHAIN.
    /// Turn this off for OpenLDAP and other directories that do not implement that rule.
    /// </summary>
    public bool UseNestedGroupMatching { get; set; } = true;

    /// <summary>Attribute holding the canonical login name that keys are published under.</summary>
    public string UsernameAttribute { get; set; } = "sAMAccountName";

    public string DisplayNameAttribute { get; set; } = "displayName";

    public string EmailAttribute { get; set; } = "mail";
}

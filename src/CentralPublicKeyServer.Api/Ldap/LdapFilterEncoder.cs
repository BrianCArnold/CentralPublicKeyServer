using System.Text;

namespace CentralPublicKeyServer.Api.Ldap;

/// <summary>Escapes values interpolated into LDAP search filters, per RFC 4515 section 3.</summary>
public static class LdapFilterEncoder
{
    public static string Escape(string value)
    {
        var builder = new StringBuilder(value.Length);

        foreach (var c in value)
        {
            switch (c)
            {
                case '\\': builder.Append("\\5c"); break;
                case '*': builder.Append("\\2a"); break;
                case '(': builder.Append("\\28"); break;
                case ')': builder.Append("\\29"); break;
                case '\0': builder.Append("\\00"); break;
                case '/': builder.Append("\\2f"); break;
                default: builder.Append(c); break;
            }
        }

        return builder.ToString();
    }
}

namespace CentralPublicKeyServer.Tests;

/// <summary>
/// Real keys produced by ssh-keygen, paired with the fingerprints ssh-keygen reported for them.
/// Using genuine material means the parser is checked against what OpenSSH actually emits rather
/// than against something merely shaped like it.
/// </summary>
public static class TestKeys
{
    /// <summary>Generated with <c>ssh-keygen -t ed25519</c>.</summary>
    public const string Ed25519 =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGl9pQVG0ZYgdkKV6CqN3zLH1fitKZmp7T24c2V6oQhM test@example";

    public const string Ed25519Fingerprint = "SHA256:oS3wC95ohb3BrjVS9gQOxPBM+83neL6+yi9YM2b+gsg";

    /// <summary>Generated with <c>ssh-keygen -t rsa -b 2048</c>.</summary>
    public const string Rsa2048 =
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDCQh8g3kVkVKnSHWwDJMKiCtsB8BtLiOdk8eJvaaoA8vlCI+51kaiEPjQt6ra5dUbnUBuZbfnareAgAaeeygwdX9R4Uu701HMI2p/o0IreZMrenm9hn8y5JoNEu36rN05z4o+Bi9t65f4cZgM/XERhWa4QK0I5zN2OLU1y9B4iUqHWYo1CJBeH8QOVLKJmEvAwTR8B5Q9pqLO8elG2YYpEpkjBelN7V0RBkUvI6V1RokHv8m/Vq2UhYAEfT0/1SAcKHdr0Fx01UNR/OZG95KwWMAYLH2xsv6hJil/d4t3P5+X7K6NeDeTWz4TnupgoQqOtDFXiRDhPBzoRB5EtCZTd rsa test key";

    public const string Rsa2048Fingerprint = "SHA256:FegEPZljFdtH8loaAv71fUMaBx5sMFxmDwi7WT11wkM";

    /// <summary>Generated with <c>ssh-keygen -t rsa -b 1024</c>.</summary>
    public const string Rsa1024 =
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC3Z8pd1yQqJNccTGQx4w6cpf1U/t88hvJPBiEJluJozVFopR1QXq+R3u1bRKY4YUCHjmlupIc8gukokrJIJgVRKmE/sE/piCRQV2sf6sXdpkNE50qSbanVogA0CPq9cZdnX/d9w5IH5KASyUknup1F8FSvYLVtugD4+6ceoSL2Nw== weak";

    public const string Rsa1024Fingerprint = "SHA256:JalTaGzIAkjanD3iusccRkdn/ShfPw17IvYGQIubZ2o";

    /// <summary>Generated with <c>ssh-keygen -t ecdsa -b 256</c>.</summary>
    public const string EcdsaP256 =
        "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBNgnYdKWrdk+sNyg0hRPPVK3/engkhdcA3mAwLFigETObtn4PjRnwMP8Fu9PmUpNFNAB/Lv47kEtLhUSkhmA7zI= ecdsa";

    public const string EcdsaP256Fingerprint = "SHA256:nR2Eusj4MJOG36lGu2BAldfGhDu2B2IcYv52UOAfU2A";
}

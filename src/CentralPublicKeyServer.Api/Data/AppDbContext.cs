using Microsoft.EntityFrameworkCore;

namespace CentralPublicKeyServer.Api.Data;

public sealed class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<AppUser> Users => Set<AppUser>();

    public DbSet<SshPublicKey> SshPublicKeys => Set<SshPublicKey>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<AppUser>(entity =>
        {
            entity.ToTable("users");
            entity.HasIndex(u => u.Username).IsUnique();
        });

        modelBuilder.Entity<SshPublicKey>(entity =>
        {
            entity.ToTable("ssh_public_keys");
            entity.HasOne(k => k.User)
                .WithMany(u => u.Keys)
                .HasForeignKey(k => k.UserId)
                .OnDelete(DeleteBehavior.Cascade);

            // The same key may legitimately be registered by two different people (shared build
            // agents, for example), so the fingerprint is only unique within a single account.
            entity.HasIndex(k => new { k.UserId, k.Fingerprint }).IsUnique();
        });
    }
}

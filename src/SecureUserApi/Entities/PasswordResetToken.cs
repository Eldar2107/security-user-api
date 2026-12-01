namespace SecureUserApi.Entities;

public sealed class PasswordResetToken
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid UserId { get; set; }
    public User User { get; set; } = null!;

    // Only SHA-256 hex digest of the CSPRNG token is persisted; raw token never hits DB.
    public string TokenHash { get; set; } = string.Empty;

    public DateTimeOffset CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset ExpiresAtUtc { get; set; }
    public DateTimeOffset? UsedAtUtc { get; set; }
    public bool IsRevoked { get; set; }
    public string? RequestIpAddress { get; set; }

    public bool IsActive(DateTimeOffset utcNow) =>
        !IsRevoked && UsedAtUtc is null && ExpiresAtUtc > utcNow;
}

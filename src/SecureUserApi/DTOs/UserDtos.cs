namespace SecureUserApi.DTOs;

public sealed record UserProfileResponse(
    Guid Id,
    string FullName,
    string Email,
    string Role,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? LastLoginAtUtc,
    DateTimeOffset? PasswordChangedAtUtc);

public sealed record AuditLogResponse(
    Guid Id,
    string MaskedEmail,
    string EventType,
    bool IsSuccess,
    string? Details,
    string? IpAddress,
    DateTimeOffset CreatedAtUtc);

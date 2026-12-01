namespace SecureUserApi.Configuration;

public sealed class JwtOptions
{
    public const string SectionName = "Jwt";

    public string Key { get; set; } = string.Empty;
    public string Issuer { get; set; } = "SecureUserApi";
    public string Audience { get; set; } = "SecureUserApiClient";
    public int AccessTokenMinutes { get; set; } = 30;
}

public sealed class SecurityOptions
{
    public const string SectionName = "Security";

    public int MaxFailedLoginAttempts { get; set; } = 5;
    public int LockoutMinutes { get; set; } = 15;
    public int ResetTokenExpiryMinutes { get; set; } = 15;
    public int LoginRateLimitPermit { get; set; } = 10;
    public int LoginRateLimitWindowSeconds { get; set; } = 60;
    public int ForgotPasswordRateLimitPermit { get; set; } = 5;
    public int ForgotPasswordRateLimitWindowSeconds { get; set; } = 60;
    public bool EnableDevSandboxOutbox { get; set; } = false;
}

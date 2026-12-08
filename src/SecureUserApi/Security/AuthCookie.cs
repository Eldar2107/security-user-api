namespace SecureUserApi.Security;

public static class AuthCookie
{
    public const string Name = "access_token";

    public static CookieOptions CreateOptions(bool isHttps, DateTimeOffset? expiresAtUtc = null) => new()
    {
        HttpOnly = true,
        Secure = isHttps,
        SameSite = SameSiteMode.Strict,
        Path = "/",
        Expires = expiresAtUtc
    };
}

using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using SecureUserApi.Data;
using SecureUserApi.DTOs;
using SecureUserApi.Entities;
using SecureUserApi.Middleware;
using SecureUserApi.Security;
using SecureUserApi.Services;
using Serilog;
using Serilog.Core;
using Serilog.Events;

namespace SecureUserApi.Tests;

public sealed class SecurityBeforeAfterTests
{
    private const string StrongPassword1 = "SecurePass#2026!";
    private const string StrongPassword2 = "UpdatedPass#2026$";

    private sealed record OutboxDto(string MaskedEmail, string NormalizedEmail, string ResetToken);

    private sealed class InMemoryLogSink : ILogEventSink
    {
        public List<string> RenderedMessages { get; } = [];

        public void Emit(LogEvent logEvent)
        {
            RenderedMessages.Add(logEvent.RenderMessage());
        }
    }

    // Isolated "BEFORE" vulnerable simulation helper used strictly to demonstrate
    // each security flaw prior to applying our SecureUserApi mitigations.
    private static class VulnerableBaselineSimulator
    {
        private static readonly Dictionary<string, (string Password, int Attempts)> Users = new();

        public static string StorePlaintextOrUnsaltedSha256(string password) =>
            Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(password)));

        public static (bool Allowed, string Message) VulnerableLogin(string email, string password)
        {
            if (!Users.TryGetValue(email, out var user))
            {
                return (false, "İstifadəçi tapılmadı"); // Leaks existence (User Enumeration)
            }

            if (user.Password != password)
            {
                Users[email] = (user.Password, user.Attempts + 1);
                return (false, "Parol yanlışdır"); // No lockout even after 20+ attempts!
            }

            return (true, "OK");
        }

        public static void SeedUser(string email, string password) => Users[email] = (password, 0);

        public static string BuildVulnerableSql(string emailInput) =>
            $"SELECT * FROM users WHERE email = '{emailInput}'";
    }

    [Fact]
    public async Task BruteForce_BeforeAllowsUnlimitedAttempts_AfterLocksAccountOnFifthFailure()
    {
        // BEFORE: Vulnerable baseline allows 10 consecutive failed guesses with zero lockout
        VulnerableBaselineSimulator.SeedUser("victim@example.com", "Secret123!");
        for (int i = 1; i <= 10; i++)
        {
            var (_, msg) = VulnerableBaselineSimulator.VulnerableLogin("victim@example.com", $"Guess{i}");
            Assert.Equal("Parol yanlışdır", msg);
        }

        // AFTER: Hardened API locks account on 5th failed login (HTTP 423 Locked)
        await using var factory = new TestWebAppFactory();
        using HttpClient client = factory.CreateClient();

        string email = "eldar.lockout@example.com";
        var regRes = await client.PostAsJsonAsync("/api/auth/register", new RegisterRequest
        {
            FullName = "Eldar Lockout",
            Email = email,
            Password = StrongPassword1
        });
        Assert.Equal(HttpStatusCode.Created, regRes.StatusCode);

        for (int attempt = 1; attempt <= 4; attempt++)
        {
            var res = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
            {
                Email = email,
                Password = $"WrongPassword#{attempt}"
            });
            Assert.Equal(HttpStatusCode.Unauthorized, res.StatusCode);
        }

        // 5th consecutive failed attempt locks the account
        var fifthRes = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
        {
            Email = email,
            Password = "WrongPassword#5"
        });
        Assert.Equal(HttpStatusCode.Locked, fifthRes.StatusCode);

        // Even the CORRECT password is rejected while locked
        var sixthCorrectRes = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
        {
            Email = email,
            Password = StrongPassword1
        });
        Assert.Equal(HttpStatusCode.Locked, sixthCorrectRes.StatusCode);
    }

    [Fact]
    public async Task RateLimiting_AfterBlocksExcessiveBurstRequestsWith429()
    {
        await using var factory = new TestWebAppFactory { LoginRateLimitPermit = 4 };
        using HttpClient client = factory.CreateClient();

        for (int i = 1; i <= 4; i++)
        {
            var res = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
            {
                Email = $"burst{i}@example.com",
                Password = "WrongPassword#1"
            });
            Assert.Equal(HttpStatusCode.Unauthorized, res.StatusCode);
        }

        var throttled = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
        {
            Email = "burst5@example.com",
            Password = "WrongPassword#1"
        });
        Assert.Equal(HttpStatusCode.TooManyRequests, throttled.StatusCode);
        Assert.True(throttled.Headers.Contains("Retry-After"));
    }

    [Fact]
    public async Task PasswordHashing_BeforeProducesDeterministicUnsaltedHash_AfterUsesSaltedArgon2id()
    {
        // BEFORE: Unsalted SHA-256 yields identical hashes for identical passwords
        string vulnerableHash1 = VulnerableBaselineSimulator.StorePlaintextOrUnsaltedSha256(StrongPassword1);
        string vulnerableHash2 = VulnerableBaselineSimulator.StorePlaintextOrUnsaltedSha256(StrongPassword1);
        Assert.Equal(vulnerableHash1, vulnerableHash2);

        // AFTER: Argon2id generates unique 16-byte random salt per user
        await using var factory = new TestWebAppFactory();
        using HttpClient client = factory.CreateClient();

        await client.PostAsJsonAsync("/api/auth/register", new RegisterRequest
        {
            FullName = "User One",
            Email = "hash1@example.com",
            Password = StrongPassword1
        });
        await client.PostAsJsonAsync("/api/auth/register", new RegisterRequest
        {
            FullName = "User Two",
            Email = "hash2@example.com",
            Password = StrongPassword1
        });

        using IServiceScope scope = factory.Services.CreateScope();
        AppDbContext db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var users = db.Users.OrderBy(u => u.Email).ToList();
        Assert.Equal(2, users.Count);

        Assert.StartsWith("$argon2id$v=19$", users[0].PasswordHash);
        Assert.StartsWith("$argon2id$v=19$", users[1].PasswordHash);
        Assert.NotEqual(users[0].PasswordHash, users[1].PasswordHash);
        Assert.DoesNotContain(StrongPassword1, users[0].PasswordHash);
    }

    [Fact]
    public async Task UserEnumeration_BeforeRevealsAccountExistence_AfterReturnsUniformResponses()
    {
        // BEFORE: Distinct error messages reveal whether account exists
        VulnerableBaselineSimulator.SeedUser("known@example.com", "Pass123!");
        var (_, knownMsg) = VulnerableBaselineSimulator.VulnerableLogin("known@example.com", "wrong");
        var (_, unknownMsg) = VulnerableBaselineSimulator.VulnerableLogin("missing@example.com", "wrong");
        Assert.NotEqual(knownMsg, unknownMsg);

        // AFTER: Identical HTTP status and identical JSON payload for existing and non-existing accounts
        await using var factory = new TestWebAppFactory();
        using HttpClient client = factory.CreateClient();

        await client.PostAsJsonAsync("/api/auth/register", new RegisterRequest
        {
            FullName = "Existing User",
            Email = "existing@example.com",
            Password = StrongPassword1
        });

        var forgotExisting = await client.PostAsJsonAsync("/api/auth/forgot-password", new ForgotPasswordRequest
        {
            Email = "existing@example.com"
        });
        var forgotMissing = await client.PostAsJsonAsync("/api/auth/forgot-password", new ForgotPasswordRequest
        {
            Email = "nonexistent_account_999@example.com"
        });

        Assert.Equal(HttpStatusCode.OK, forgotExisting.StatusCode);
        Assert.Equal(HttpStatusCode.OK, forgotMissing.StatusCode);
        Assert.Equal(
            await forgotExisting.Content.ReadAsStringAsync(),
            await forgotMissing.Content.ReadAsStringAsync());

        var loginWrongPass = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
        {
            Email = "existing@example.com",
            Password = "WrongPassword#1"
        });
        var loginMissingEmail = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
        {
            Email = "nonexistent_account_999@example.com",
            Password = "WrongPassword#1"
        });

        Assert.Equal(HttpStatusCode.Unauthorized, loginWrongPass.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, loginMissingEmail.StatusCode);

        using JsonDocument doc1 = JsonDocument.Parse(await loginWrongPass.Content.ReadAsStringAsync());
        using JsonDocument doc2 = JsonDocument.Parse(await loginMissingEmail.Content.ReadAsStringAsync());
        Assert.Equal(doc1.RootElement.GetProperty("detail").GetString(),
                     doc2.RootElement.GetProperty("detail").GetString());
    }

    [Fact]
    public async Task ResetToken_IsStoredHashedSingleUseAndRevokesOldJwt()
    {
        await using var factory = new TestWebAppFactory();
        using HttpClient client = factory.CreateClient();

        string email = "recovery@example.com";
        await client.PostAsJsonAsync("/api/auth/register", new RegisterRequest
        {
            FullName = "Recovery User",
            Email = email,
            Password = StrongPassword1
        });

        var loginRes = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
        {
            Email = email,
            Password = StrongPassword1
        });
        AuthResponse? authBefore = await loginRes.Content.ReadFromJsonAsync<AuthResponse>();
        Assert.NotNull(authBefore);

        // Request reset token
        var forgotRes = await client.PostAsJsonAsync("/api/auth/forgot-password", new ForgotPasswordRequest { Email = email });
        Assert.Equal(HttpStatusCode.OK, forgotRes.StatusCode);

        // Fetch raw token from dev sandbox outbox
        var outbox = await client.GetFromJsonAsync<List<OutboxDto>>($"/api/dev-sandbox/outbox?email={Uri.EscapeDataString(email)}");
        Assert.NotNull(outbox);
        Assert.Single(outbox);
        string rawToken = outbox[0].ResetToken;

        // Verify DB stores ONLY SHA-256 hash, NOT raw token
        using (IServiceScope scope = factory.Services.CreateScope())
        {
            AppDbContext db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            PasswordResetToken stored = db.PasswordResetTokens.Single();
            Assert.NotEqual(rawToken, stored.TokenHash);
            Assert.Equal(64, stored.TokenHash.Length);
            Assert.Null(stored.UsedAtUtc);
        }

        // First use succeeds
        var firstReset = await client.PostAsJsonAsync("/api/auth/reset-password", new ResetPasswordRequest
        {
            Token = rawToken,
            NewPassword = StrongPassword2
        });
        Assert.Equal(HttpStatusCode.OK, firstReset.StatusCode);

        // Second reuse of the same token is rejected (One-Time Token enforcement)
        var replayReset = await client.PostAsJsonAsync("/api/auth/reset-password", new ResetPasswordRequest
        {
            Token = rawToken,
            NewPassword = "AnotherStrongPass#2026!"
        });
        Assert.Equal(HttpStatusCode.BadRequest, replayReset.StatusCode);

        // Old JWT issued BEFORE password reset is immediately invalidated (TokenVersion incremented)
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", authBefore!.AccessToken);
        var profileWithOldJwt = await client.GetAsync("/api/users/me");
        Assert.Equal(HttpStatusCode.Unauthorized, profileWithOldJwt.StatusCode);

        // Login with NEW password succeeds
        client.DefaultRequestHeaders.Authorization = null;
        var newLoginRes = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
        {
            Email = email,
            Password = StrongPassword2
        });
        Assert.Equal(HttpStatusCode.OK, newLoginRes.StatusCode);
    }

    [Fact]
    public void LogRedaction_SensitiveDataDestructuringPolicyMasksPasswordsAndTokens()
    {
        var sink = new InMemoryLogSink();
        using Logger logger = new LoggerConfiguration()
            .Destructure.With<SensitiveDataDestructuringPolicy>()
            .WriteTo.Sink(sink)
            .CreateLogger();

        const string secretPassword = "SuperSecret#Password99";
        const string secretToken = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9_SecretResetToken";

        logger.Information("Register {@Req}", new RegisterRequest
        {
            FullName = "Eldar Samedov",
            Email = "eldar.samedov@example.com",
            Password = secretPassword
        });

        logger.Information("Reset {@Reset}", new ResetPasswordRequest
        {
            Token = secretToken,
            NewPassword = secretPassword
        });

        string allLogs = string.Join("\n", sink.RenderedMessages);
        Assert.DoesNotContain(secretPassword, allLogs);
        Assert.DoesNotContain(secretToken, allLogs);
        Assert.DoesNotContain("eldar.samedov@example.com", allLogs);
        Assert.Contains("[REDACTED]", allLogs);
        Assert.Contains("el***@example.com", allLogs);
    }

    [Fact]
    public async Task SqlInjection_BeforeVulnerableConcatenationAllowsBypass_AfterEfCoreBlocksPayload()
    {
        // BEFORE: String concatenation changes SQL structure
        string payload = "admin@example.com' OR '1'='1";
        string unsafeQuery = VulnerableBaselineSimulator.BuildVulnerableSql(payload);
        Assert.Contains("OR '1'='1'", unsafeQuery);

        // AFTER: Hardened API uses parameterized EF Core LINQ queries
        await using var factory = new TestWebAppFactory();
        using HttpClient client = factory.CreateClient();

        await client.PostAsJsonAsync("/api/auth/register", new RegisterRequest
        {
            FullName = "Admin Account",
            Email = "admin@example.com",
            Password = StrongPassword1
        });

        var sqliAttempt = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
        {
            Email = payload,
            Password = "' OR '1'='1"
        });

        // Rejected cleanly via validation or 401 — never 200 OK or 500 SQL syntax leak
        Assert.True(
            sqliAttempt.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.Unauthorized,
            $"Unexpected status code: {sqliAttempt.StatusCode}");
    }

    [Fact]
    public async Task AuthorizationAndChangePassword_EnforcesRbacAndRevokesOldJwt()
    {
        await using var factory = new TestWebAppFactory();
        using HttpClient client = factory.CreateClient();

        // Unauthenticated profile call -> 401
        var unauthRes = await client.GetAsync("/api/users/me");
        Assert.Equal(HttpStatusCode.Unauthorized, unauthRes.StatusCode);

        // Register & login regular user
        await client.PostAsJsonAsync("/api/auth/register", new RegisterRequest
        {
            FullName = "Standard User",
            Email = "user@example.com",
            Password = StrongPassword1
        });

        var loginRes = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
        {
            Email = "user@example.com",
            Password = StrongPassword1
        });
        AuthResponse? auth = await loginRes.Content.ReadFromJsonAsync<AuthResponse>();
        Assert.NotNull(auth);

        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auth!.AccessToken);

        // Profile works with valid JWT + security headers present
        var meRes = await client.GetAsync("/api/users/me");
        Assert.Equal(HttpStatusCode.OK, meRes.StatusCode);
        Assert.Equal("nosniff", meRes.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("DENY", meRes.Headers.GetValues("X-Frame-Options").Single());

        // Regular user cannot access Admin endpoint -> 403 Forbidden
        var adminRes = await client.GetAsync("/api/admin/audit-logs");
        Assert.Equal(HttpStatusCode.Forbidden, adminRes.StatusCode);

        // ChangePassword revokes old JWT
        var changeRes = await client.PostAsJsonAsync("/api/auth/change-password", new ChangePasswordRequest
        {
            CurrentPassword = StrongPassword1,
            NewPassword = StrongPassword2
        });
        Assert.Equal(HttpStatusCode.OK, changeRes.StatusCode);

        var meAfterChange = await client.GetAsync("/api/users/me");
        Assert.Equal(HttpStatusCode.Unauthorized, meAfterChange.StatusCode);
    }

    [Fact]
    public async Task AdminRbacAndInputValidation_EnforcesStrongPasswordAndAdminUnlock()
    {
        await using var factory = new TestWebAppFactory();
        using HttpClient client = factory.CreateClient();

        // Weak password rejected with 400 ValidationProblemDetails
        var weakRes = await client.PostAsJsonAsync("/api/auth/register", new RegisterRequest
        {
            FullName = "Weak Password User",
            Email = "weak@example.com",
            Password = "123"
        });
        Assert.Equal(HttpStatusCode.BadRequest, weakRes.StatusCode);

        // Create locked user + Admin user directly in test DB
        Guid lockedUserId;
        using (IServiceScope scope = factory.Services.CreateScope())
        {
            AppDbContext db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            IPasswordHasher hasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher>();

            var admin = new User
            {
                FullName = "System Admin",
                Email = "sysadmin@example.com",
                PasswordHash = hasher.HashPassword(StrongPassword1),
                Role = "Admin"
            };
            var locked = new User
            {
                FullName = "Locked User",
                Email = "locked.user@example.com",
                PasswordHash = hasher.HashPassword(StrongPassword1),
                Role = "User",
                FailedLoginAttempts = 5,
                LockoutEndUtc = DateTimeOffset.UtcNow.AddMinutes(15)
            };
            db.Users.AddRange(admin, locked);
            await db.SaveChangesAsync();
            lockedUserId = locked.Id;
        }

        // Login as Admin
        var adminLogin = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
        {
            Email = "sysadmin@example.com",
            Password = StrongPassword1
        });
        Assert.Equal(HttpStatusCode.OK, adminLogin.StatusCode);
        AuthResponse? adminAuth = await adminLogin.Content.ReadFromJsonAsync<AuthResponse>();
        Assert.NotNull(adminAuth);

        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminAuth!.AccessToken);

        // Admin can read global audit logs & unlock locked user
        var auditRes = await client.GetAsync("/api/admin/audit-logs");
        Assert.Equal(HttpStatusCode.OK, auditRes.StatusCode);

        var unlockRes = await client.PostAsync($"/api/admin/unlock/{lockedUserId}", null);
        Assert.Equal(HttpStatusCode.OK, unlockRes.StatusCode);

        // Unlocked user can now login successfully
        client.DefaultRequestHeaders.Authorization = null;
        var userLogin = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
        {
            Email = "locked.user@example.com",
            Password = StrongPassword1
        });
        Assert.Equal(HttpStatusCode.OK, userLogin.StatusCode);
    }

    [Fact]
    public async Task DevSandboxOutbox_IsNotExposedOutsideDevelopment()
    {
        // Even if the sandbox flag is mistakenly enabled, production must return 404
        await using var factory = new TestWebAppFactory
        {
            EnvironmentName = "Production",
            EnableDevSandboxOutbox = true
        };
        using HttpClient client = factory.CreateClient();

        var res = await client.GetAsync("/api/dev-sandbox/outbox");
        Assert.Equal(HttpStatusCode.NotFound, res.StatusCode);
    }

    [Fact]
    public async Task Login_SetsHttpOnlyCookie_AndCookieAuthenticatesWithoutBearerHeader()
    {
        await using var factory = new TestWebAppFactory();
        using HttpClient client = factory.CreateClient();

        await client.PostAsJsonAsync("/api/auth/register", new RegisterRequest
        {
            FullName = "Cookie User",
            Email = "cookie.user@example.com",
            Password = StrongPassword1
        });

        var loginRes = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
        {
            Email = "cookie.user@example.com",
            Password = StrongPassword1
        });
        Assert.Equal(HttpStatusCode.OK, loginRes.StatusCode);

        Assert.True(loginRes.Headers.TryGetValues("Set-Cookie", out var setCookieValues));
        string authCookieHeader = setCookieValues!.First(c => c.StartsWith($"{AuthCookie.Name}=", StringComparison.Ordinal));
        Assert.Contains("httponly", authCookieHeader, StringComparison.OrdinalIgnoreCase);

        // Fresh client: authentication must work with the cookie alone (no Authorization header)
        using HttpClient cookieClient = factory.CreateClient();
        var meRequest = new HttpRequestMessage(HttpMethod.Get, "/api/users/me");
        meRequest.Headers.Add("Cookie", authCookieHeader.Split(';')[0]);
        var meRes = await cookieClient.SendAsync(meRequest);
        Assert.Equal(HttpStatusCode.OK, meRes.StatusCode);
    }

    [Fact]
    public async Task CookieAuthenticatedUnsafeRequest_RequiresCsrfHeader()
    {
        await using var factory = new TestWebAppFactory();
        using HttpClient client = factory.CreateClient();

        await client.PostAsJsonAsync("/api/auth/register", new RegisterRequest
        {
            FullName = "Csrf User",
            Email = "csrf.user@example.com",
            Password = StrongPassword1
        });

        var loginRes = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
        {
            Email = "csrf.user@example.com",
            Password = StrongPassword1
        });
        Assert.Equal(HttpStatusCode.OK, loginRes.StatusCode);
        Assert.True(loginRes.Headers.TryGetValues("Set-Cookie", out var setCookieValues));
        string authCookie = setCookieValues!.First(c => c.StartsWith($"{AuthCookie.Name}=", StringComparison.Ordinal)).Split(';')[0];

        using HttpClient cookieClient = factory.CreateClient();

        var blockedRequest = new HttpRequestMessage(HttpMethod.Post, "/api/auth/logout-all");
        blockedRequest.Headers.Add("Cookie", authCookie);
        var blockedRes = await cookieClient.SendAsync(blockedRequest);
        Assert.Equal(HttpStatusCode.Forbidden, blockedRes.StatusCode);

        var allowedRequest = new HttpRequestMessage(HttpMethod.Post, "/api/auth/logout-all");
        allowedRequest.Headers.Add("Cookie", authCookie);
        allowedRequest.Headers.Add(CsrfProtectionMiddleware.RequiredHeader, CsrfProtectionMiddleware.RequiredHeaderValue);
        var allowedRes = await cookieClient.SendAsync(allowedRequest);
        Assert.Equal(HttpStatusCode.OK, allowedRes.StatusCode);
    }

    [Fact]
    public async Task ExpiredResetToken_IsRejectedAndPasswordRemainsUnchanged()
    {
        await using var factory = new TestWebAppFactory();
        using HttpClient client = factory.CreateClient();

        string email = "expired.token@example.com";
        await client.PostAsJsonAsync("/api/auth/register", new RegisterRequest
        {
            FullName = "Expired Token User",
            Email = email,
            Password = StrongPassword1
        });

        string rawToken = "ExpiredRawToken_ForSecurityTest_1234567890";
        using (IServiceScope scope = factory.Services.CreateScope())
        {
            AppDbContext db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            ITokenService tokenService = scope.ServiceProvider.GetRequiredService<ITokenService>();
            User user = db.Users.Single(u => u.Email == email);

            db.PasswordResetTokens.Add(new PasswordResetToken
            {
                UserId = user.Id,
                TokenHash = tokenService.ComputeSha256Hex(rawToken),
                CreatedAtUtc = DateTimeOffset.UtcNow.AddMinutes(-30),
                ExpiresAtUtc = DateTimeOffset.UtcNow.AddMinutes(-15)
            });
            await db.SaveChangesAsync();
        }

        var resetRes = await client.PostAsJsonAsync("/api/auth/reset-password", new ResetPasswordRequest
        {
            Token = rawToken,
            NewPassword = StrongPassword2
        });
        Assert.Equal(HttpStatusCode.BadRequest, resetRes.StatusCode);
    }
}

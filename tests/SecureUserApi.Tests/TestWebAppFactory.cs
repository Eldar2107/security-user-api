using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SecureUserApi.Data;

namespace SecureUserApi.Tests;

public sealed class TestWebAppFactory : WebApplicationFactory<Program>
{
    private readonly string _dbName = $"SecureUserApi_Test_{Guid.NewGuid():N}";

    public int LoginRateLimitPermit { get; init; } = 30;
    public int ForgotRateLimitPermit { get; init; } = 20;
    public string EnvironmentName { get; init; } = "Development";
    public bool EnableDevSandboxOutbox { get; init; } = true;

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment(EnvironmentName);
        builder.UseSetting("Jwt:Key", "TestOnly_SuperStrong_256Bit_SigningKey_ChangeInProd_2026!");
        builder.UseSetting("Jwt:Issuer", "SecureUserApi");
        builder.UseSetting("Jwt:Audience", "SecureUserApiClient");
        builder.UseSetting("Jwt:AccessTokenMinutes", "30");
        builder.UseSetting("ConnectionStrings:DefaultConnection", "Host=localhost;Port=5432;Database=test_inmemory;Username=postgres;Password=test");
        builder.UseSetting("Security:MaxFailedLoginAttempts", "5");
        builder.UseSetting("Security:LockoutMinutes", "15");
        builder.UseSetting("Security:ResetTokenExpiryMinutes", "15");
        builder.UseSetting("Security:LoginRateLimitPermit", LoginRateLimitPermit.ToString());
        builder.UseSetting("Security:LoginRateLimitWindowSeconds", "60");
        builder.UseSetting("Security:ForgotPasswordRateLimitPermit", ForgotRateLimitPermit.ToString());
        builder.UseSetting("Security:ForgotPasswordRateLimitWindowSeconds", "60");
        builder.UseSetting("Security:EnableDevSandboxOutbox", EnableDevSandboxOutbox.ToString());

        builder.ConfigureServices(services =>
        {
            services.RemoveAll<IDbContextOptionsConfiguration<AppDbContext>>();
            services.RemoveAll<DbContextOptions<AppDbContext>>();
            services.RemoveAll<AppDbContext>();

            services.AddDbContext<AppDbContext>(options =>
                options.UseInMemoryDatabase(_dbName)
                       .ConfigureWarnings(w => w.Ignore(InMemoryEventId.TransactionIgnoredWarning)));
        });
    }
}

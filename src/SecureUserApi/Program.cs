using System.Reflection;
using System.Security.Claims;
using System.Text;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using Microsoft.OpenApi;
using SecureUserApi.Configuration;
using SecureUserApi.Data;
using SecureUserApi.Middleware;
using SecureUserApi.Security;
using SecureUserApi.Services;
using Serilog;

var builder = WebApplication.CreateBuilder(args);

// 1. Structured Logging with automatic Sensitive Data Redaction
builder.Host.UseSerilog((context, services, configuration) =>
{
    configuration
        .ReadFrom.Configuration(context.Configuration)
        .Destructure.With<SensitiveDataDestructuringPolicy>()
        .Enrich.FromLogContext()
        .WriteTo.Console(outputTemplate: "[{Timestamp:HH:mm:ss} {Level:u3}] {Message:lj}{NewLine}{Exception}")
        .WriteTo.File(
            path: Path.Combine("logs", "security-api-.log"),
            rollingInterval: RollingInterval.Day,
            retainedFileCountLimit: 14,
            outputTemplate: "{Timestamp:yyyy-MM-dd HH:mm:ss.fff zzz} [{Level:u3}] {Message:lj}{NewLine}{Exception}");
});

// 2. Strongly-typed Options
builder.Services.Configure<JwtOptions>(builder.Configuration.GetSection(JwtOptions.SectionName));
builder.Services.Configure<SecurityOptions>(builder.Configuration.GetSection(SecurityOptions.SectionName));

JwtOptions jwtOptions = builder.Configuration.GetSection(JwtOptions.SectionName).Get<JwtOptions>() ?? new JwtOptions();
SecurityOptions securityOptions = builder.Configuration.GetSection(SecurityOptions.SectionName).Get<SecurityOptions>() ?? new SecurityOptions();

// 3. Database (PostgreSQL + EF Core parameterized queries)
string? connectionString = builder.Configuration.GetConnectionString("DefaultConnection");
builder.Services.AddDbContext<AppDbContext>(options =>
{
    if (!string.IsNullOrWhiteSpace(connectionString) && !connectionString.Contains("SET_VIA_USER_SECRETS"))
    {
        options.UseNpgsql(connectionString);
    }
    else
    {
        // Fallback placeholder for design-time / unconfigured inspection; real secrets must come from user-secrets or env
        options.UseNpgsql("Host=localhost;Port=5432;Database=secure_user_db;Username=postgres;Password=missing_secret");
    }
});

// 4. Security & Application Services
builder.Services.AddSingleton<IPasswordHasher, Argon2PasswordHasher>();
builder.Services.AddSingleton<ITokenService, JwtTokenService>();
builder.Services.AddSingleton<IPasswordResetDeliveryService, DevSandboxResetDeliveryService>();
builder.Services.AddScoped<IAuditService, AuditService>();
builder.Services.AddScoped<IAuthService, AuthService>();

// 5. JWT Authentication with strict validation + TokenVersion / Lockout revocation checks
byte[] signingKeyBytes = Encoding.UTF8.GetBytes(jwtOptions.Key);
if (!EF.IsDesignTime && (signingKeyBytes.Length < 32 || jwtOptions.Key.StartsWith("SET_VIA_USER_SECRETS", StringComparison.Ordinal)))
{
    throw new InvalidOperationException(
        "Jwt:Key must be configured via dotnet user-secrets or environment variables (minimum 32 characters / 256 bits).");
}

if (signingKeyBytes.Length < 32)
{
    signingKeyBytes = Encoding.UTF8.GetBytes("DesignTimePlaceholderKey_NotUsedAtRuntime_32CharsMinimum!");
}

builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = jwtOptions.Issuer,
            ValidateAudience = true,
            ValidAudience = jwtOptions.Audience,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(signingKeyBytes),
            ClockSkew = TimeSpan.Zero
        };

        options.Events = new JwtBearerEvents
        {
            OnMessageReceived = context =>
            {
                // Swagger/API clients use the Authorization header; the portal uses the HttpOnly cookie
                if (!context.Request.Headers.ContainsKey("Authorization") &&
                    context.Request.Cookies.TryGetValue(AuthCookie.Name, out string? cookieToken) &&
                    !string.IsNullOrWhiteSpace(cookieToken))
                {
                    context.Token = cookieToken;
                }

                return Task.CompletedTask;
            },
            OnTokenValidated = async context =>
            {
                string? userIdRaw = context.Principal?.FindFirstValue(ClaimTypes.NameIdentifier);
                string? tokenVersionRaw = context.Principal?.FindFirstValue(JwtTokenService.TokenVersionClaim);

                if (!Guid.TryParse(userIdRaw, out Guid userId) || !int.TryParse(tokenVersionRaw, out int tokenVersion))
                {
                    context.Fail("Etibarsız token strukturu.");
                    return;
                }

                AppDbContext db = context.HttpContext.RequestServices.GetRequiredService<AppDbContext>();
                var userState = await db.Users
                    .AsNoTracking()
                    .Where(u => u.Id == userId)
                    .Select(u => new { u.TokenVersion, u.LockoutEndUtc })
                    .FirstOrDefaultAsync(context.HttpContext.RequestAborted);

                if (userState is null ||
                    userState.TokenVersion != tokenVersion ||
                    (userState.LockoutEndUtc.HasValue && userState.LockoutEndUtc.Value > DateTimeOffset.UtcNow))
                {
                    context.Fail("Token ləğv edilib və ya hesab bloklanıb.");
                }
            }
        };
    });

builder.Services.AddAuthorization();

// 6. Rate Limiting (Brute Force & DoS protection)
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.OnRejected = async (context, token) =>
    {
        if (context.Lease.TryGetMetadata(MetadataName.RetryAfter, out TimeSpan retryAfter))
        {
            context.HttpContext.Response.Headers.RetryAfter = Math.Ceiling(retryAfter.TotalSeconds).ToString();
        }

        var problem = new ProblemDetails
        {
            Status = StatusCodes.Status429TooManyRequests,
            Title = "Sorğu limiti aşılıb (Rate Limit)",
            Detail = "Həddindən artıq sorğu göndərildi. Zəhmət olmasa bir qədər gözləyin və yenidən cəhd edin.",
            Instance = context.HttpContext.Request.Path
        };
        context.HttpContext.Response.StatusCode = StatusCodes.Status429TooManyRequests;
        await context.HttpContext.Response.WriteAsJsonAsync(problem, token);
    };

    options.AddPolicy("auth-login", httpContext =>
        RateLimitPartition.GetFixedWindowLimiter(
            partitionKey: GetClientIp(httpContext),
            factory: _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = securityOptions.LoginRateLimitPermit,
                Window = TimeSpan.FromSeconds(securityOptions.LoginRateLimitWindowSeconds),
                QueueLimit = 0,
                AutoReplenishment = true
            }));

    options.AddPolicy("auth-register", httpContext =>
        RateLimitPartition.GetFixedWindowLimiter(
            partitionKey: GetClientIp(httpContext),
            factory: _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 10,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0,
                AutoReplenishment = true
            }));

    options.AddPolicy("auth-forgot", httpContext =>
        RateLimitPartition.GetFixedWindowLimiter(
            partitionKey: GetClientIp(httpContext),
            factory: _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = securityOptions.ForgotPasswordRateLimitPermit,
                Window = TimeSpan.FromSeconds(securityOptions.ForgotPasswordRateLimitWindowSeconds),
                QueueLimit = 0,
                AutoReplenishment = true
            }));
});

// 7. Controllers, Safe Exception Handling, Validation, Swagger/OpenAPI
builder.Services.AddExceptionHandler<GlobalExceptionHandler>();
builder.Services.AddProblemDetails();
builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(options =>
{
    options.SwaggerDoc("v1", new OpenApiInfo
    {
        Title = "Təhlükəsiz İstifadəçi Hesablarının İdarə Edilməsi API",
        Version = "v1",
        Description = "Brute Force bloklaması, Argon2id heşləməsi, JWT autentifikasiyası, Rate Limiting, Anti-User Enumeration və birdəfəlik bərpa tokenləri ilə mühafizə olunan ASP.NET Core Web API."
    });

    string xmlFile = $"{Assembly.GetExecutingAssembly().GetName().Name}.xml";
    string xmlPath = Path.Combine(AppContext.BaseDirectory, xmlFile);
    if (File.Exists(xmlPath))
    {
        options.IncludeXmlComments(xmlPath);
    }

    options.AddSecurityDefinition("Bearer", new OpenApiSecurityScheme
    {
        Name = "Authorization",
        Type = SecuritySchemeType.Http,
        Scheme = "bearer",
        BearerFormat = "JWT",
        In = ParameterLocation.Header,
        Description = "JWT Access Token daxil edin (yalnız token dəyərini yazın)."
    });

    options.AddSecurityRequirement(document => new OpenApiSecurityRequirement
    {
        [new OpenApiSecuritySchemeReference("Bearer", document)] = []
    });
});

var app = builder.Build();

app.UseExceptionHandler();
app.UseMiddleware<SecurityHeadersMiddleware>();

if (!app.Environment.IsDevelopment())
{
    app.UseHsts();
    app.UseHttpsRedirection();
}

app.UseSerilogRequestLogging(options =>
{
    options.MessageTemplate = "HTTP {RequestMethod} {RequestPath} responded {StatusCode} in {Elapsed:0.0000} ms";
});

app.UseSwagger();
app.UseSwaggerUI(options =>
{
    options.SwaggerEndpoint("/swagger/v1/swagger.json", "SecureUserApi v1");
    options.RoutePrefix = "swagger";
});

app.UseDefaultFiles();
app.UseStaticFiles();

app.UseRateLimiter();
app.UseAuthentication();
app.UseMiddleware<CsrfProtectionMiddleware>();
app.UseAuthorization();

app.MapControllers();

app.Run();

static string GetClientIp(HttpContext context) =>
    context.Connection.RemoteIpAddress?.ToString() ?? "unknown";

public partial class Program { }

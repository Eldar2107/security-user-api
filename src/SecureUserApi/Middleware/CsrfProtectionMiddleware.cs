using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SecureUserApi.Security;

namespace SecureUserApi.Middleware;

/// <summary>
/// Cookie ilə autentifikasiya olunan dəyişiklik sorğularında CSRF müdafiəsi.
/// SameSite=Strict-ə əlavə olaraq xüsusi başlıq tələb edilir; Bearer header ilə gələn API müştəriləri təsirlənmir.
/// </summary>
public sealed class CsrfProtectionMiddleware(RequestDelegate next)
{
    public const string RequiredHeader = "X-Requested-With";
    public const string RequiredHeaderValue = "XMLHttpRequest";

    public async Task InvokeAsync(HttpContext context)
    {
        if (RequiresCsrfCheck(context) && !HasCsrfHeader(context.Request))
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            await context.Response.WriteAsJsonAsync(new ProblemDetails
            {
                Status = StatusCodes.Status403Forbidden,
                Title = "CSRF yoxlaması uğursuz oldu",
                Detail = $"Cookie ilə autentifikasiya olunmuş sorğular {RequiredHeader}: {RequiredHeaderValue} başlığını tələb edir.",
                Instance = context.Request.Path
            });
            return;
        }

        await next(context);
    }

    private static bool RequiresCsrfCheck(HttpContext context)
    {
        if (HttpMethods.IsGet(context.Request.Method) ||
            HttpMethods.IsHead(context.Request.Method) ||
            HttpMethods.IsOptions(context.Request.Method) ||
            HttpMethods.IsTrace(context.Request.Method))
        {
            return false;
        }

        if (context.User.Identity?.IsAuthenticated != true ||
            !context.Request.Cookies.ContainsKey(AuthCookie.Name) ||
            context.Request.Headers.ContainsKey("Authorization"))
        {
            return false;
        }

        return context.GetEndpoint()?.Metadata.GetMetadata<IAuthorizeData>() is not null;
    }

    private static bool HasCsrfHeader(HttpRequest request) =>
        string.Equals(
            request.Headers[RequiredHeader].ToString(),
            RequiredHeaderValue,
            StringComparison.OrdinalIgnoreCase);
}

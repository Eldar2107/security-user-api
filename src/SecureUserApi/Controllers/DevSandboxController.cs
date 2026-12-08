using System.Net;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using SecureUserApi.Configuration;
using SecureUserApi.Services;

namespace SecureUserApi.Controllers;

/// <summary>
/// Yalnız Development rejimində və yalnız lokal (loopback) sorğular üçün simulyasiya edilmiş e-poçt qutusunu göstərir.
/// Digər bütün hallarda 404 qaytarır ki, bərpa tokenləri veb üzərindən əlçatan olmasın.
/// </summary>
[ApiController]
[Route("api/dev-sandbox")]
[AllowAnonymous]
public sealed class DevSandboxController(
    IPasswordResetDeliveryService deliveryService,
    IOptions<SecurityOptions> securityOptions,
    IWebHostEnvironment environment) : ControllerBase
{
    [HttpGet("outbox")]
    public IActionResult GetOutbox([FromQuery] string? email = null)
    {
        if (!environment.IsDevelopment() ||
            !securityOptions.Value.EnableDevSandboxOutbox ||
            !IsLoopbackRequest())
        {
            return NotFound();
        }

        if (!string.IsNullOrWhiteSpace(email))
        {
            SimulatedResetMessage? latest = deliveryService.GetLatestForEmail(email);
            return Ok(latest is null ? Array.Empty<SimulatedResetMessage>() : new[] { latest });
        }

        return Ok(deliveryService.GetAllMessages());
    }

    private bool IsLoopbackRequest()
    {
        IPAddress? remoteIp = HttpContext.Connection.RemoteIpAddress;
        if (remoteIp is null)
        {
            return true;
        }

        if (remoteIp.IsIPv4MappedToIPv6)
        {
            remoteIp = remoteIp.MapToIPv4();
        }

        return IPAddress.IsLoopback(remoteIp);
    }
}

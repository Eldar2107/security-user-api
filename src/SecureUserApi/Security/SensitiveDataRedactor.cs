using System.Reflection;
using Serilog.Core;
using Serilog.Events;

namespace SecureUserApi.Security;

public static class SensitiveDataRedactor
{
    public const string RedactedValue = "[REDACTED]";

    private static readonly HashSet<string> SensitivePropertyNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Password",
        "CurrentPassword",
        "NewPassword",
        "ConfirmPassword",
        "PasswordHash",
        "Token",
        "AccessToken",
        "RefreshToken",
        "ResetToken",
        "TokenHash",
        "Authorization",
        "Secret",
        "Key",
        "ConnectionString"
    };

    public static bool IsSensitiveProperty(string propertyName) =>
        SensitivePropertyNames.Contains(propertyName);

    public static string MaskEmail(string? email)
    {
        if (string.IsNullOrWhiteSpace(email))
        {
            return "[empty]";
        }

        string trimmed = email.Trim();
        int atIndex = trimmed.IndexOf('@');
        if (atIndex <= 0)
        {
            return "***";
        }

        string local = trimmed[..atIndex];
        string domain = trimmed[(atIndex + 1)..];
        string visible = local.Length switch
        {
            1 => "*",
            2 => $"{local[0]}*",
            _ => $"{local[..2]}***"
        };

        return $"{visible}@{domain}";
    }
}

public sealed class SensitiveDataDestructuringPolicy : IDestructuringPolicy
{
    public bool TryDestructure(object value, ILogEventPropertyValueFactory propertyValueFactory, out LogEventPropertyValue result)
    {
        Type type = value.GetType();
        if (type.Namespace is null || !type.Namespace.StartsWith("SecureUserApi", StringComparison.Ordinal))
        {
            result = null!;
            return false;
        }

        PropertyInfo[] properties = type.GetProperties(BindingFlags.Public | BindingFlags.Instance);
        var logProperties = new List<LogEventProperty>(properties.Length);

        foreach (PropertyInfo prop in properties)
        {
            if (SensitiveDataRedactor.IsSensitiveProperty(prop.Name))
            {
                logProperties.Add(new LogEventProperty(prop.Name, new ScalarValue(SensitiveDataRedactor.RedactedValue)));
            }
            else if (string.Equals(prop.Name, "Email", StringComparison.OrdinalIgnoreCase))
            {
                string? emailVal = prop.GetValue(value) as string;
                logProperties.Add(new LogEventProperty(prop.Name, new ScalarValue(SensitiveDataRedactor.MaskEmail(emailVal))));
            }
            else
            {
                object? propVal = prop.GetValue(value);
                logProperties.Add(new LogEventProperty(prop.Name, propertyValueFactory.CreatePropertyValue(propVal, destructureObjects: true)));
            }
        }

        result = new StructureValue(logProperties, type.Name);
        return true;
    }
}

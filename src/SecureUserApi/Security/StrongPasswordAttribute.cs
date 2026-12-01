using System.ComponentModel.DataAnnotations;
using System.Text.RegularExpressions;

namespace SecureUserApi.Security;

[AttributeUsage(AttributeTargets.Property | AttributeTargets.Field)]
public sealed class StrongPasswordAttribute : ValidationAttribute
{
    private static readonly Regex UpperRegex = new("[A-Z]", RegexOptions.Compiled);
    private static readonly Regex LowerRegex = new("[a-z]", RegexOptions.Compiled);
    private static readonly Regex DigitRegex = new("[0-9]", RegexOptions.Compiled);
    private static readonly Regex SpecialRegex = new("[^a-zA-Z0-9]", RegexOptions.Compiled);

    protected override ValidationResult? IsValid(object? value, ValidationContext validationContext)
    {
        if (value is not string password || string.IsNullOrWhiteSpace(password))
        {
            return new ValidationResult("Parol boş ola bilməz.");
        }

        if (password.Length < 10 || password.Length > 128)
        {
            return new ValidationResult("Parol ən azı 10, ən çox 128 simvoldan ibarət olmalıdır.");
        }

        if (!UpperRegex.IsMatch(password) ||
            !LowerRegex.IsMatch(password) ||
            !DigitRegex.IsMatch(password) ||
            !SpecialRegex.IsMatch(password))
        {
            return new ValidationResult(
                "Parolda ən azı 1 böyük hərf, 1 kiçik hərf, 1 rəqəm və 1 xüsusi simvol olmalıdır.");
        }

        return ValidationResult.Success;
    }
}

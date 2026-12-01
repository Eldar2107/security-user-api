using System.Security.Cryptography;
using System.Text;
using Konscious.Security.Cryptography;

namespace SecureUserApi.Security;

public interface IPasswordHasher
{
    string HashPassword(string password);
    bool VerifyPassword(string password, string encodedHash);
    void VerifyDummy(string password);
}

public sealed class Argon2PasswordHasher : IPasswordHasher
{
    // OWASP 2024/2025 minimum Argon2id baseline: 19 MiB memory, 2 iterations, 1 parallelism
    private const int SaltSize = 16;
    private const int HashSize = 32;
    private const int MemorySizeKb = 19456;
    private const int Iterations = 2;
    private const int Parallelism = 1;

    private static readonly string DummyHash = new Argon2PasswordHasher().HashPassword("Dummy#TimingNormalization!2026");

    public string HashPassword(string password)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);

        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        byte[] hash = ComputeArgon2id(password, salt, MemorySizeKb, Iterations, Parallelism);

        return $"$argon2id$v=19$m={MemorySizeKb},t={Iterations},p={Parallelism}${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}";
    }

    public bool VerifyPassword(string password, string encodedHash)
    {
        if (string.IsNullOrEmpty(password) || string.IsNullOrWhiteSpace(encodedHash))
        {
            return false;
        }

        string[] parts = encodedHash.Split('$', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 5 || parts[0] != "argon2id" || parts[1] != "v=19")
        {
            return false;
        }

        if (!TryParseParams(parts[2], out int mem, out int iter, out int par))
        {
            return false;
        }

        try
        {
            byte[] salt = Convert.FromBase64String(parts[3]);
            byte[] expectedHash = Convert.FromBase64String(parts[4]);
            byte[] actualHash = ComputeArgon2id(password, salt, mem, iter, par);

            return CryptographicOperations.FixedTimeEquals(actualHash, expectedHash);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    public void VerifyDummy(string password)
    {
        _ = VerifyPassword(string.IsNullOrEmpty(password) ? "dummy" : password, DummyHash);
    }

    private static byte[] ComputeArgon2id(string password, byte[] salt, int memoryKb, int iterations, int parallelism)
    {
        using var argon2 = new Argon2id(Encoding.UTF8.GetBytes(password))
        {
            Salt = salt,
            MemorySize = memoryKb,
            Iterations = iterations,
            DegreeOfParallelism = parallelism
        };

        return argon2.GetBytes(HashSize);
    }

    private static bool TryParseParams(string segment, out int memoryKb, out int iterations, out int parallelism)
    {
        memoryKb = 0;
        iterations = 0;
        parallelism = 0;

        foreach (string kv in segment.Split(','))
        {
            string[] pair = kv.Split('=');
            if (pair.Length != 2 || !int.TryParse(pair[1], out int val))
            {
                return false;
            }

            switch (pair[0])
            {
                case "m": memoryKb = val; break;
                case "t": iterations = val; break;
                case "p": parallelism = val; break;
                default: return false;
            }
        }

        return memoryKb > 0 && iterations > 0 && parallelism > 0;
    }
}

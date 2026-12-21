using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Sentinel.Agent.Core.Nex;

public sealed record NexValidationResult(
    bool Valid,
    string State,
    string Reason,
    NexCanonicalPayload? Payload);

public static class NexPolicyValidator
{
    public static NexValidationResult ValidateDeployment(
        NexDeploymentRecord deployment,
        string currentEndpointId,
        int activePolicyVersion,
        string? provisionedHmacKeyHex,
        Func<string, bool> hasSeenNonce,
        DateTimeOffset? nowOverride = null)
    {
        var now = nowOverride ?? DateTimeOffset.UtcNow;

        if (!string.Equals(deployment.TargetEndpointId, currentEndpointId, StringComparison.Ordinal))
            return new(false, "rejected", "Deployment targetEndpointId does not match this endpoint.", null);

        if (deployment.ExpiresAt <= now)
            return new(false, "expired", "NEX deployment command has expired.", null);

        if (string.IsNullOrWhiteSpace(deployment.Nonce) || deployment.Nonce.Length < 12)
            return new(false, "rejected", "Missing or weak deployment replay nonce.", null);

        if (hasSeenNonce(deployment.Nonce))
            return new(false, "rejected", "Replay detected: deployment nonce was already processed.", null);

        if (string.IsNullOrWhiteSpace(deployment.CanonicalPayload) || string.IsNullOrWhiteSpace(deployment.PayloadSha256))
            return new(false, "rejected", "Missing canonical payload or SHA-256 digest.", null);

        var actualSha256 = ComputeSha256Hex(deployment.CanonicalPayload);
        if (!FixedTimeHexEquals(actualSha256, deployment.PayloadSha256))
            return new(false, "rejected", "Payload integrity check failed (SHA-256 mismatch).", null);

        if (!string.IsNullOrWhiteSpace(provisionedHmacKeyHex))
        {
            if (string.IsNullOrWhiteSpace(deployment.SignatureHmac))
                return new(false, "rejected", "Missing HMAC signature required by provisioned NEX key.", null);

            var expectedHmac = ComputeHmacSha256Hex(provisionedHmacKeyHex, deployment.CanonicalPayload);
            if (!FixedTimeHexEquals(expectedHmac, deployment.SignatureHmac))
                return new(false, "rejected", "Cryptographic HMAC signature verification failed.", null);
        }

        NexCanonicalPayload? payload;
        try
        {
            payload = JsonSerializer.Deserialize<NexCanonicalPayload>(
                deployment.CanonicalPayload,
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
        }
        catch (Exception ex)
        {
            return new(false, "rejected", $"Invalid canonical payload JSON: {ex.Message}", null);
        }

        if (payload == null)
            return new(false, "rejected", "Parsed canonical payload is empty.", null);

        if (!string.Equals(payload.TargetEndpointId, currentEndpointId, StringComparison.Ordinal))
            return new(false, "rejected", "Signed payload targetEndpointId mismatch.", null);

        if (!string.Equals(payload.Nonce, deployment.Nonce, StringComparison.Ordinal))
            return new(false, "rejected", "Signed payload nonce mismatch.", null);

        if (payload.Mode is not ("normal" or "protected"))
            return new(false, "rejected", $"Invalid operating mode '{payload.Mode}'.", null);

        if (payload.PolicyVersion < activePolicyVersion && !payload.RollbackAuthorized)
            return new(false, "rejected", $"Rollback blocked: version {payload.PolicyVersion} < active version {activePolicyVersion}.", null);

        return new(true, "received", "Signature, integrity, nonce, and version verified.", payload);
    }

    public static string ComputeSha256Hex(string text)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(text));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    public static string ComputeHmacSha256Hex(string hexOrUtf8Key, string text)
    {
        byte[] keyBytes;
        try
        {
            keyBytes = Convert.FromHexString(hexOrUtf8Key.Trim());
        }
        catch
        {
            keyBytes = Encoding.UTF8.GetBytes(hexOrUtf8Key.Trim());
        }
        using var hmac = new HMACSHA256(keyBytes);
        var mac = hmac.ComputeHash(Encoding.UTF8.GetBytes(text));
        return Convert.ToHexString(mac).ToLowerInvariant();
    }

    private static bool FixedTimeHexEquals(string a, string b)
    {
        var aBytes = Encoding.ASCII.GetBytes(a.Trim().ToLowerInvariant());
        var bBytes = Encoding.ASCII.GetBytes(b.Trim().ToLowerInvariant());
        return aBytes.Length == bBytes.Length && CryptographicOperations.FixedTimeEquals(aBytes, bBytes);
    }
}

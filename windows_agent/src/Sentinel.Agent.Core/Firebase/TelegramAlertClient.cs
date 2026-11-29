using System.Net.Http.Headers;
using System.Security.Authentication;
using System.Text;
using System.Text.Json;

namespace Sentinel.Agent.Core.Firebase;

public sealed class TelegramAlertClient : IDisposable
{
    private readonly HttpClient _http;

    public TelegramAlertClient()
    {
        var handler = new SocketsHttpHandler
        {
            SslOptions = new System.Net.Security.SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
            }
        };
        _http = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(25)
        };
    }

    public async Task<(bool Ok, string Message)> SendMessageAsync(
        string botToken,
        string chatId,
        string text,
        CancellationToken ct)
    {
        try
        {
            var url = $"https://api.telegram.org/bot{Uri.EscapeDataString(botToken.Trim())}/sendMessage";
            var json = JsonSerializer.Serialize(new
            {
                chat_id = chatId.Trim(),
                text
            });
            using var content = new StringContent(json, Encoding.UTF8, "application/json");
            using var resp = await _http.PostAsync(url, content, ct);
            var body = await resp.Content.ReadAsStringAsync(ct);
            return resp.IsSuccessStatusCode
                ? (true, "Delivered Telegram alert message.")
                : (false, $"Telegram sendMessage failed ({(int)resp.StatusCode}): {body[..Math.Min(160, body.Length)]}");
        }
        catch (Exception ex)
        {
            return (false, $"Telegram message exception: {ex.Message}");
        }
    }

    public async Task<(bool Ok, string Message)> SendPhotoAsync(
        string botToken,
        string chatId,
        byte[] jpegBytes,
        string fileName,
        string caption,
        CancellationToken ct)
    {
        try
        {
            var url = $"https://api.telegram.org/bot{Uri.EscapeDataString(botToken.Trim())}/sendPhoto";
            using var form = new MultipartFormDataContent();
            form.Add(new StringContent(chatId.Trim()), "chat_id");
            form.Add(new StringContent(caption), "caption");

            var imageContent = new ByteArrayContent(jpegBytes);
            imageContent.Headers.ContentType = new MediaTypeHeaderValue("image/jpeg");
            form.Add(imageContent, "photo", fileName);

            using var resp = await _http.PostAsync(url, form, ct);
            var body = await resp.Content.ReadAsStringAsync(ct);
            return resp.IsSuccessStatusCode
                ? (true, $"Uploaded {fileName} ({jpegBytes.Length} bytes).")
                : (false, $"Telegram sendPhoto failed ({(int)resp.StatusCode}): {body[..Math.Min(160, body.Length)]}");
        }
        catch (Exception ex)
        {
            return (false, $"Telegram photo upload exception: {ex.Message}");
        }
    }

    public void Dispose() => _http.Dispose();
}

using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;

namespace QaydUI.Services;

public sealed class PipeClient
{
    private const string PipeName = "QaydCore";

    public async Task<JsonDocument> SendCommandAsync(object payload, CancellationToken ct = default)
    {
        using var pipe = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await pipe.ConnectAsync(2500, ct);

        string json = JsonSerializer.Serialize(payload) + "\n";
        byte[] bytes = Encoding.UTF8.GetBytes(json);
        await pipe.WriteAsync(bytes, ct);
        await pipe.FlushAsync(ct);

        using var reader = new StreamReader(pipe, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
        string? line = await reader.ReadLineAsync(ct);
        if (string.IsNullOrWhiteSpace(line))
        {
            return JsonDocument.Parse("{\"ok\":false,\"error\":\"Empty response from QaydService\"}");
        }
        return JsonDocument.Parse(line);
    }
}

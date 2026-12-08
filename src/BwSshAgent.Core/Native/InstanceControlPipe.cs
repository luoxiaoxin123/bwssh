using System.Diagnostics;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;

namespace BwSshAgent.Core.Native;

public sealed class ControlRequest
{
    public string Command { get; set; } = "";
    public string? Action { get; set; }
    public string? Id { get; set; }
    public string? CallerDesktop { get; set; }
}

public sealed class ControlResponse
{
    public bool Ok { get; set; }
    public string Desktop { get; set; } = "";
    public int Pid { get; set; }
    public bool Yielding { get; set; }
}

/// <summary>
/// Tiny current-user-only named pipe used by secondary bwssh instances to show the main window,
/// forward Toast button actions (when DCOM launches a separate activator process), and ask a
/// hidden-desktop instance to yield when the user launches bwssh on <c>WinSta0\Default</c>.
/// </summary>
public sealed class InstanceControlPipe : IAsyncDisposable
{
    private const int MaxLineBytes = 8 * 1024;

    private readonly string _pipeName;
    private readonly Func<ControlRequest, ControlResponse> _handler;
    private CancellationTokenSource? _cts;
    private Task? _loop;

    public InstanceControlPipe(Func<ControlRequest, ControlResponse> handler, string? pipeName = null)
    {
        _handler = handler;
        _pipeName = pipeName ?? DefaultPipeName;
    }

    public static string DefaultPipeName => $"bwssh-control-s{Process.GetCurrentProcess().SessionId}";

    public void Start()
    {
        if (_loop != null)
        {
            return;
        }
        _cts = new CancellationTokenSource();
        _loop = Task.Run(() => AcceptLoopAsync(_cts.Token));
    }

    public async Task StopAsync()
    {
        if (_cts == null)
        {
            return;
        }
        await _cts.CancelAsync();
        try
        {
            if (_loop != null)
            {
                await _loop;
            }
        }
        catch (OperationCanceledException)
        {
        }
        _cts.Dispose();
        _cts = null;
        _loop = null;
    }

    public async ValueTask DisposeAsync() => await StopAsync();

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream? server = null;
            try
            {
                server = new NamedPipeServerStream(
                    _pipeName,
                    PipeDirection.InOut,
                    NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly,
                    4096,
                    4096);
                await server.WaitForConnectionAsync(ct);
                var connected = server;
                server = null;
                _ = Task.Run(() => HandleClientAsync(connected, ct), CancellationToken.None);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                Log.Warn($"Control pipe accept failed: {ex.Message}");
                try
                {
                    await Task.Delay(250, ct);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
            finally
            {
                if (server != null)
                {
                    await server.DisposeAsync();
                }
            }
        }
    }

    private async Task HandleClientAsync(NamedPipeServerStream pipe, CancellationToken serverCt)
    {
        await using var _ = pipe;
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(serverCt);
            cts.CancelAfter(TimeSpan.FromSeconds(3));
            var line = await ReadLineAsync(pipe, cts.Token);
            if (string.IsNullOrEmpty(line))
            {
                return;
            }
            var request = JsonSerializer.Deserialize<ControlRequest>(line);
            if (request == null || string.IsNullOrEmpty(request.Command))
            {
                return;
            }
            var response = _handler(request);
            var payload = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(response) + "\n");
            await pipe.WriteAsync(payload, cts.Token);
            await pipe.FlushAsync(cts.Token);
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException or JsonException)
        {
        }
        catch (Exception ex)
        {
            Log.Warn($"Control pipe request failed: {ex.Message}");
        }
    }

    /// <summary>
    /// Sends a single control request and waits for the primary instance's acknowledgment.
    /// Retries briefly within <paramref name="timeout"/> in case the primary instance is still starting up.
    /// </summary>
    public static ControlResponse? TrySend(ControlRequest request, TimeSpan timeout, string? pipeName = null)
    {
        pipeName ??= DefaultPipeName;
        var deadline = Stopwatch.StartNew();
        while (deadline.Elapsed < timeout)
        {
            var remaining = timeout - deadline.Elapsed;
            if (remaining <= TimeSpan.Zero)
            {
                break;
            }
            try
            {
                using var client = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
                var connectMs = (int)Math.Clamp(remaining.TotalMilliseconds, 50, 500);
                client.Connect(connectMs);

                var ioMs = Math.Max(200, (int)(timeout - deadline.Elapsed).TotalMilliseconds);
                using var cts = new CancellationTokenSource(ioMs);
                var payload = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(request) + "\n");
                client.WriteAsync(payload, cts.Token).AsTask().GetAwaiter().GetResult();
                client.FlushAsync(cts.Token).GetAwaiter().GetResult();

                var replyLine = ReadLineAsync(client, cts.Token).GetAwaiter().GetResult();
                return string.IsNullOrEmpty(replyLine) ? null : JsonSerializer.Deserialize<ControlResponse>(replyLine);
            }
            catch (TimeoutException)
            {
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or OperationCanceledException or JsonException)
            {
                if (deadline.Elapsed >= timeout)
                {
                    break;
                }
                Thread.Sleep(50);
            }
        }
        return null;
    }

    private static async Task<string?> ReadLineAsync(Stream stream, CancellationToken ct)
    {
        var buffer = new byte[MaxLineBytes];
        var count = 0;
        var single = new byte[1];
        while (count < buffer.Length)
        {
            var read = await stream.ReadAsync(single.AsMemory(0, 1), ct);
            if (read == 0)
            {
                break;
            }
            if (single[0] == (byte)'\n')
            {
                return Encoding.UTF8.GetString(buffer, 0, count);
            }
            if (single[0] != (byte)'\r')
            {
                buffer[count++] = single[0];
            }
        }
        return count > 0 && count < buffer.Length ? Encoding.UTF8.GetString(buffer, 0, count) : null;
    }
}

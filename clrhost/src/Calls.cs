using System;
using System.Buffers;
using System.IO;
using System.Text.Json;
using System.Threading;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost;

/// <summary>Turns a CALL into its RESULT.</summary>
internal sealed class Calls(Session session, params IOp[] more)
{
    private static readonly string[] s_stops = ["", "read_budget", "timeout", "channel", "cancelled", "helper_memory"];

    private readonly OpTable _ops = new(more);

    public byte[] Answer(byte[] call, CancellationToken cancelled)
    {
        string name = "";
        try
        {
            using JsonDocument document = JsonDocument.Parse(call);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
                throw new OpException("bad_arg", "the call is no JSON object");
            name = Args.Text(document.RootElement, "op");
            document.RootElement.TryGetProperty("args", out JsonElement args);
            IOp op = _ops.Get(name);

            session.Begin(cancelled);
            byte[] data = Json.Write(op.Run(session, args));
            return data.Length < Frames.MaxPayload - 1024 ? Accept(data)
                : Refuse("bad_arg", $"the answer to '{name}' is too large", "ask for less at once");
        }
        catch (OpException e)
        {
            return Refuse(e.Kind, e.Message, e.Hint);
        }
        catch (JsonException e)
        {
            return Refuse("bad_arg", $"the call is no valid JSON: {e.Message}");
        }
        catch (Exception e) when (e is InvalidDataException or ClrDiagnosticsException)
        {
            // Nothing was missing, so it is as ClrMD says. The first one means that the runtime has no heap yet, which
            // changes; the second one that the debugging DLL cannot be loaded or does not fit, and that stays so.
            Log.Write(name, e);
            (string kind, string hint) = ("clr_unsupported", "");
            if (name != "open" && session.Reader is not RemoteReader)
                hint = "the program may still have been starting when the dump was taken: take another one";
            else if (name != "open" && e is InvalidDataException)
                (kind, hint) = ("clr_starting", "the runtime is not ready yet: call again in a moment. If it stays so, it cannot be inspected");
            return Refuse(kind, $"{name}: the debugging DLL cannot work with this runtime ({e.GetType().Name})", hint);
        }
        catch (Exception e)
        {
            // The text of the exception may have been written by the target, or name files of this PC.
            Log.Write(name, e);
            return Refuse("clr_helper_failed", $"{name}: {e.GetType().Name}");
        }
    }

    private byte[] Accept(byte[] data)
    {
        var buffer = new ArrayBufferWriter<byte>(data.Length + 100);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteBoolean("ok", true);
            writer.WritePropertyName("data");
            writer.WriteRawValue(data, skipInputValidation: true);
            writer.WriteString("stop", s_stops[(int)session.Stop]);
            writer.WriteNumber("holes", session.Holes);
            writer.WritePropertyName("gaps");
            JsonSerializer.Serialize(writer, session.Gaps, Json.Options);
            writer.WriteString("lost", session.Lost);
            writer.WriteEndObject();
        }
        return buffer.WrittenSpan.ToArray();
    }

    private static byte[] Refuse(string kind, string error, string hint = "") =>
        Json.Write(new { ok = false, kind, error = Text.Cut(error), hint });
}

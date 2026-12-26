using System;
using System.IO;
using System.Linq;
using System.Text.Json;

namespace Pry.ClrHost.Ops;

/// <summary>
/// A piece of a file that pry is to save: the assembly that dump_assembly has just made, or a debugging DLL that was
/// downloaded. This process can write nowhere but in its own folder, and pry opens nothing that lies there.
/// </summary>
internal sealed class FilePiece : IOp
{
    public const int MaxLength = 8 << 20;       // as base64 it has to fit into an answer

    public string Name => "file_piece";

    /// <summary>Empty when the file is not here any more: another one was made since.</summary>
    public object Run(Session s, JsonElement args)
    {
        string sha256 = Args.Text(args, "sha256");
        int from = Args.Number(args, "from", 0);
        byte[]? file = s.Made is { } made && made.Sha256 == sha256 ? made.Bytes : Downloaded(s, sha256);
        if (file is null || from < 0 || from >= file.Length)
            return new { };
        if (file.Length - from <= MaxLength)
            s.Made = null;
        return new { bytes = Of(file, from), size = file.Length };
    }

    /// <summary>In JSON this is base64.</summary>
    public static ReadOnlyMemory<byte> Of(byte[] file, int from) => file.AsMemory(from, Math.Min(MaxLength, file.Length - from));

    private static byte[]? Downloaded(Session s, string sha256) =>
        s.Runtimes.Select(r => r.Dac).FirstOrDefault(d => d?.Origin == "symbol_server" && d.Sha256 == sha256) is DacFile dac
            ? File.ReadAllBytes(dac.Path) : null;
}

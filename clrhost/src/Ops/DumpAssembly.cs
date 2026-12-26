using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>
/// Saves the file of a loaded assembly. It gets its name from its contents, never from the target, and lands in the
/// folder that pry names, whole or not at all.
/// </summary>
internal sealed class DumpAssembly : IOp
{
    private const int MaxPieces = 64;
    private const int MaxName = 100;

    public string Name => "dump_assembly";

    public object Run(Session s, JsonElement args)
    {
        string folder = Args.Text(args, "folder");
        if (!Path.IsPathFullyQualified(folder))
            throw new OpException("bad_arg", "'folder' has to be a full path");

        AssemblyImage? image = null;
        var row = new Row();
        s.Attempt(() =>
        {
            ClrModule module = AssemblyModules.Find(s, s.Runtime(args), args);
            image = AssemblyImage.FromTarget(s, module);
            row.Text("module", AssemblyModules.NameOf(s, module)).Address("base", module.ImageBase)
               .Text("target_path", Path.IsPathFullyQualified(module.Name ?? "") ? module.Name : null);
        });
        if (image is null)
            return new { };

        string sha256 = Convert.ToHexStringLower(SHA256.HashData(image.Bytes));
        string file = sha256 + (image.IsDll ? ".dll" : ".exe");
        bool isNew = Save(folder, file, image.Bytes);
        row.Set("assembly", CleanName(image)).Set("kind", image.Kind).Set("machine", image.Machine)
           .Set("layout", image.IsFlat == true ? "flat" : "mapped").Set("size", image.Bytes.Length)
           .Set("sha256", sha256).Set("file", file).Set("is_new", isNew).Set("is_size_known", image.IsSizeKnown)
           .Set("unreadable", Rows(image.Unreadable)).Set("unreadable_bytes", image.Unreadable.Sum(p => (long)p.Size))
           .Set("not_loaded", Rows(image.NotLoaded)).Set("not_loaded_bytes", image.NotLoaded.Sum(p => (long)p.Size))
           .Set("signature", image.Signature is Piece signature ? Rows([signature])[0] : null)
           .Set("metadata_is_whole", image.Metadata.Size != 0 && !image.Lacks(image.Metadata));
        return new { row };
    }

    /// <summary>False when the very same file is there already.</summary>
    private static bool Save(string folder, string name, byte[] bytes)
    {
        string path = Path.Combine(folder, name);
        string draft = $"{path}.{Environment.ProcessId}.tmp";
        try
        {
            Directory.CreateDirectory(folder);
            if (File.Exists(path) && File.ReadAllBytes(path).AsSpan().SequenceEqual(bytes))
                return false;
            using (var file = new FileStream(draft, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                file.Write(bytes);
                file.Flush(flushToDisk: true);
            }
            File.Move(draft, path, overwrite: true);        // what is there under this name has other contents, so it is damaged
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            File.Delete(draft);
            throw new OpException("write_failed", $"cannot save the assembly: {e.Message}");
        }
    }

    /// <summary>What the assembly calls itself, without anything that is special in a path, a command or a text.</summary>
    private static string? CleanName(AssemblyImage image)
    {
        try
        {
            using var code = new AssemblyCode(image);
            return code.Name is string name ? Clean(name) : null;
        }
        catch (OpException)
        {
            return null;            // its metadata is damaged; the file is saved all the same
        }
    }

    internal static string? Clean(string name)
    {
        var clean = new StringBuilder();
        foreach (char c in name.AsSpan(0, Math.Min(name.Length, MaxName)))
            clean.Append(char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_' ? c : '_');
        string text = clean.ToString().Trim('.');
        return text.Length != 0 ? text : null;
    }

    private static List<Row> Rows(IEnumerable<Piece> pieces) =>
        pieces.Take(MaxPieces).Select(p => new Row().Set("offset", p.Offset).Set("size", p.Size)).ToList();
}

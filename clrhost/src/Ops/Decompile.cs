using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection.Metadata;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>
/// A type or member of an assembly as C#. The assembly is a module of the target, or a file of pry's store, for which no
/// target has to be open.
/// </summary>
internal sealed class Decompile : IOp
{
    // of the text in one answer, as JSON. All of an answer has to fit into 16 MiB; the names in it take 4 of them at most
    private const int MaxTextBytes = 10 << 20;
    private const int MaxMembers = 500;
    private const int MaxReferences = 200;
    private const int MaxReferenceName = 200;

    private Result? _last;          // only when nothing was missing, so that a later call may use it
    private Result? _told;          // what the last answer was about

    public string Name => "decompile";

    public object Run(Session s, JsonElement args)
    {
        if (Args.Text(args, "more_of") is { Length: > 0 } id)
            return More(id, Args.Number(args, "from_char", 0), Args.Number(args, "end_char", 0));
        string type = Args.Text(args, "type").Trim();
        int token = Args.Number(args, "token", 0);
        if (type.Length != 0 == (token != 0))
            throw new OpException("bad_arg", "pass one of 'type' and 'token'");
        using var limit = new CancellationTokenSource();
        if (Args.Number(args, "max_ms", 0) is var time and > 0)
            limit.CancelAfter(time);

        AssemblyImage? image = null;
        AssemblyReferences references = AssemblyReferences.None();
        var row = new Row();
        if (Args.Text(args, "file") is { Length: > 0 } path)
        {
            image = AssemblyImage.FromFile(path);
        }
        else
        {
            s.Attempt(() =>
            {
                ClrRuntime runtime = s.Runtime(args);
                ClrModule module = AssemblyModules.Find(s, runtime, args);
                references = AssemblyReferences.Of(s, runtime);
                image = AssemblyImage.FromTarget(s, module);
                row.Text("module", AssemblyModules.NameOf(s, module)).Address("base", module.ImageBase);
            });
        }
        if (image is null)
            return new { };
        if (image.Kind == "none")
        {
            throw new OpException("pe_parse", "this is no .NET assembly: it has no .NET header",
                "a single-file program holds its assemblies inside: dump_assembly saves them from the running process");
        }
        if (image.Lacks(image.Metadata))
            throw new OpException("read_failed", "a part of the metadata of this module could not be read, so its names would be wrong");

        // The same text is asked for in several parts, and making it takes longest.
        string key = $"{Convert.ToHexString(SHA256.HashData(image.Bytes))} {token} {type}";
        Result result = _last?.Key == key ? _last : Make(s, image, references, type, token, limit);
        _last = result.Text is null || s.IsStopped || s.Holes != 0 ? null : result with { Key = key };
        _told = result;
        return Describe(row, image, result, args);
    }

    /// <summary>
    /// The next piece of a text that did not fit into one answer. This reads nothing of the target. Empty when it is not
    /// the text of the last answer: somebody else has asked for another one since.
    /// </summary>
    private object More(string id, int from, int end)
    {
        if (_told is not { Text: string text } told || told.TextId != id || from < 0 || from > end || end > text.Length)
            return new { };
        int to = from + Characters.Fitting(text.AsSpan(from, end - from), MaxTextBytes);
        return new { text = text[from..to], to_char = to };
    }

    private static Result Make(Session s, AssemblyImage image, AssemblyReferences references, string type, int token,
                               CancellationTokenSource limit)
    {
        using var code = new AssemblyCode(image);
        Member? what = null;
        string? owner = null, text = null;
        bool isFull = false;
        List<Member> members = [];
        try
        {
            var types = new AssemblyTypes(code.Metadata, limit.Token);
            EntityHandle handle = type.Length != 0 ? types.Find(type) : types.Resolve(token);
            what = new Member(handle, AssemblyTypes.KindOf(handle), types.MemberName(handle));
            owner = types.OwnerOf(handle) is { IsNil: false } o ? types.NameOf(o) : null;
            if (what.Kind == "type" && owner is null)
                throw new OpException("pe_parse", $"this type cannot be decompiled: {types.WhyNoName((TypeDefinitionHandle)handle)}");
            members = code.Look(types, handle, limit.Token);
            AssemblyText written = code.Decompile(s, types, handle, references, limit);
            (text, isFull) = (written.ToString(), written.IsFull);
        }
        catch (OperationCanceledException)
        {
            // what is known by now is the answer
        }
        catch (BadImageFormatException e)
        {
            throw new OpException("pe_parse", $"its metadata is damaged: {Text.Quote(e.Message)}");
        }
        return new Result("", what, owner, text, isFull, members, code.Problems, code.ProblemCount, code.Native, code.NativeCount,
                          references.Used.ToArray(), references.Missing.ToArray());
    }

    private static object Describe(Row row, AssemblyImage image, Result result, JsonElement args)
    {
        if (result.What is Member what)
        {
            row.Set("token", AssemblyTypes.TokenOf(what.Handle)).Set("kind", what.Kind).Text("name", what.Name);
            if (what.Kind != "type")
                row.Text("type", result.Owner);
        }
        row.Set("image", image.Kind)
           .Set("references_used", Names(result.Used)).Set("references_missing", Names(result.Missing))
           .Set("problems", result.Problems.Select(p => p.ToRow())).Set("problem_count", result.ProblemCount)
           .Set("native", result.Native.Select(m => m.ToRow())).Set("native_count", result.NativeCount);

        Excerpt? part = result.Text is null ? null : Excerpt.Of(result.Text, Math.Max(0, Args.Number(args, "first_line", 0)),
            Math.Max(1, Args.Number(args, "max_lines", int.MaxValue)), Math.Max(100, Args.Number(args, "max_chars", int.MaxValue)));
        string? piece = part is null ? null
            : result.Text!.Substring(part.Start, Characters.Fitting(result.Text.AsSpan(part.Start, part.Length), MaxTextBytes));
        return new
        {
            row,
            text = piece,
            // the piece is from here to there, and all that was asked for ends there
            from_char = part?.Start,
            to_char = part?.Start + piece?.Length,
            end_char = part?.Start + part?.Length,
            first_line = part?.FirstLine,
            lines = part?.Lines,
            all_lines = part?.AllLines,
            all_chars = result.Text?.Length,
            text_id = result.TextId,
            is_line_cut = part?.IsLineCut,
            line_chars = part?.LineChars,
            is_full = result.IsFull,
            out_of_time = result.Text is null,
            members = result.Members.Take(MaxMembers).Select(m => m.ToRow()),
            member_count = result.Members.Count,
        };
    }

    private static string[] Names(string[] all) =>
        all.Take(MaxReferences).Select(n => n.Length > MaxReferenceName ? n[..MaxReferenceName] : n).ToArray();

    /// <summary>What is <c>Text</c> null for: there was no time to make it.</summary>
    private sealed record Result(string Key, Member? What, string? Owner, string? Text, bool IsFull, List<Member> Members,
                                 List<Member> Problems, int ProblemCount, List<Member> Native, int NativeCount,
                                 string[] Used, string[] Missing)
    {
        /// <summary>The same for the same text only: parts that were asked for one after the other may be of two.</summary>
        public string? TextId { get; } = Text is null ? null
            : Convert.ToHexStringLower(SHA256.HashData(MemoryMarshal.AsBytes(Text.AsSpan())).AsSpan(0, 8));
    }
}

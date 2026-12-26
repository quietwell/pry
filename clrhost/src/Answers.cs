using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Pry.ClrHost;

/// <summary>How answers are written.</summary>
internal static class Json
{
    public static JsonSerializerOptions Options { get; } = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    public static byte[] Write(object value) => JsonSerializer.SerializeToUtf8Bytes(value, Options);
}

internal static class Text
{
    /// <summary>Characters of any text from the target. A hostile one may have a name of megabytes.</summary>
    public const int MaxLength = 1024;

    public static string Hex(ulong value) => "0x" + value.ToString("x", CultureInfo.InvariantCulture);

    public static string Cut(string text) => text.Length > MaxLength ? text[..MaxLength] : text;

    /// <summary>
    /// A text from the target for use within a sentence of ours: short, in quotation marks that it cannot
    /// close, and on one line. Whoever reads the sentence may take what is in it for our words otherwise.
    /// </summary>
    public static string Quote(string? text)
    {
        const int Most = 80;
        text ??= "";
        string cut = text.Length > Most ? text[..Most] : text;
        return $"\"{string.Concat(cut.Select(c => IsHarmless(c) ? c : '_'))}{(text.Length > Most ? "..." : "")}\"";
    }

    private static bool IsHarmless(char c) => c is not ('"' or '\'' or '`') && char.GetUnicodeCategory(c) is not
        (UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.Surrogate or UnicodeCategory.PrivateUse
         or UnicodeCategory.OtherNotAssigned or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator
         or UnicodeCategory.InitialQuotePunctuation or UnicodeCategory.FinalQuotePunctuation);
}

/// <summary>
/// A number with a fraction, also when that is zero. 2 to the power of 53 without a point would pass for a whole
/// number, one that JSON readers may round, and -0 for 0.
/// </summary>
[JsonConverter(typeof(Converter))]
internal readonly record struct Real(string Digits)
{
    public static object Of(object? value) => value switch
    {
        double number when double.IsFinite(number) => new Real(number.ToString("R", CultureInfo.InvariantCulture)),
        float number when float.IsFinite(number) => new Real(number.ToString("R", CultureInfo.InvariantCulture)),
        _ => value!,
    };

    public override string ToString() => Digits;

    internal sealed class Converter : JsonConverter<Real>
    {
        public override Real Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) => throw new NotSupportedException();

        public override void Write(Utf8JsonWriter writer, Real value, JsonSerializerOptions options) =>
            writer.WriteRawValue(value.Digits.AsSpan().ContainsAny('.', 'E') ? value.Digits : value.Digits + ".0");
    }
}

/// <summary>One row of an answer. Texts are cut to a bounded length; the row then says <c>truncated</c>.</summary>
internal sealed class Row : Dictionary<string, object?>
{
    public Row Text(string key, string? value)
    {
        if (value is { Length: > Pry.ClrHost.Text.MaxLength })
        {
            value = Pry.ClrHost.Text.Cut(value);
            this["truncated"] = true;
        }
        this[key] = value;
        return this;
    }

    /// <summary>An address; null for 0, which stands for "there is none" everywhere in ClrMD.</summary>
    public Row Address(string key, ulong value)
    {
        this[key] = value == 0 ? null : Pry.ClrHost.Text.Hex(value);
        return this;
    }

    public Row Set(string key, object? value)
    {
        this[key] = value;
        return this;
    }
}

/// <summary>
/// The rows of an answer. They are written as they come, so that their size is known: a RESULT holds
/// 16 MiB. Rows that do not fit are left out, and that counts as a hole.
/// </summary>
[JsonConverter(typeof(Converter))]
internal sealed class RowList(TargetReader reader)
{
    private const int MaxBytes = 12 << 20;

    private readonly List<byte[]> _rows = [];
    private int _bytes;

    public int Count => _rows.Count;

    public bool IsFull { get; private set; }

    /// <summary>False when the row did not fit.</summary>
    public bool Add(Row row)
    {
        if (IsFull)
            return false;
        byte[] json = Json.Write(row);
        if (json.Length > MaxBytes - _bytes)
        {
            IsFull = true;
            reader.Miss(Gap.Cut);
            return false;
        }
        _bytes += json.Length + 1;
        _rows.Add(json);
        return true;
    }

    internal sealed class Converter : JsonConverter<RowList>
    {
        public override RowList Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            throw new NotSupportedException();

        public override void Write(Utf8JsonWriter writer, RowList value, JsonSerializerOptions options)
        {
            writer.WriteStartArray();
            foreach (byte[] row in value._rows)
                writer.WriteRawValue(row, skipInputValidation: true);
            writer.WriteEndArray();
        }
    }
}

/// <summary>Reads the arguments of a call; a wrong one is a <c>bad_arg</c>.</summary>
internal static class Args
{
    public static string Text(JsonElement args, string name, string otherwise = "")
    {
        if (!TryGet(args, name, out JsonElement value))
            return otherwise;
        return value.ValueKind == JsonValueKind.String ? Characters(value, name) : throw Wrong(name, "a text");
    }

    /// <summary>The name of a value whose names are chosen by the caller.</summary>
    public static string NameOf(JsonProperty property, string name)
    {
        try
        {
            return property.Name;
        }
        catch (InvalidOperationException)
        {
            throw new OpException("bad_arg", $"a name in '{name}' has half of a surrogate pair, which is no character");
        }
    }

    /// <summary>JSON can write half of a pair of characters, which is no text; .NET refuses to read it then.</summary>
    public static string Characters(JsonElement value, string name)
    {
        try
        {
            return value.GetString()!;
        }
        catch (InvalidOperationException)
        {
            throw new OpException("bad_arg", $"'{name}' has half of a surrogate pair, which is no character", "leave it out, or look at all values and pick");
        }
    }

    public static int Number(JsonElement args, string name, int otherwise)
    {
        if (!TryGet(args, name, out JsonElement value))
            return otherwise;
        return value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out int number)
            ? number : throw Wrong(name, "a whole number");
    }

    public static bool Flag(JsonElement args, string name) =>
        TryGet(args, name, out JsonElement value) && (value.ValueKind is JsonValueKind.True or JsonValueKind.False
            ? value.GetBoolean() : throw Wrong(name, "true or false"));

    /// <summary>The items of a list; none when it is missing.</summary>
    public static IEnumerable<JsonElement> List(JsonElement args, string name)
    {
        if (!TryGet(args, name, out JsonElement value))
            return [];
        return value.ValueKind == JsonValueKind.Array ? value.EnumerateArray() : throw Wrong(name, "a list");
    }

    /// <summary>An address: a number, or text like "0x7ff8a0001000".</summary>
    public static ulong Address(JsonElement value, string name)
    {
        if (value.ValueKind == JsonValueKind.Number && value.TryGetUInt64(out ulong number))
            return number;
        if (value.ValueKind == JsonValueKind.String && value.GetString() is string text
            && text.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
            && ulong.TryParse(text.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out number))
            return number;
        throw Wrong(name, "an address like \"0x7ff8a0001000\"");
    }

    public static ulong Address(JsonElement args, string name, ulong otherwise) =>
        TryGet(args, name, out JsonElement value) ? Address(value, name) : otherwise;

    private static bool TryGet(JsonElement args, string name, out JsonElement value)
    {
        value = default;
        return args.ValueKind == JsonValueKind.Object && args.TryGetProperty(name, out value)
            && value.ValueKind != JsonValueKind.Null;
    }

    private static OpException Wrong(string name, string wanted) => new("bad_arg", $"'{name}' has to be {wanted}");
}

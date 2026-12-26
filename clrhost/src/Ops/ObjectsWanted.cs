using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Numerics;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

internal enum Fit
{
    No,
    Yes,

    /// <summary>There is no value to compare with, but another object can have one.</summary>
    Null,

    /// <summary>The value has not been read.</summary>
    Unknown,

    /// <summary>
    /// This one cannot be compared with what is wanted, and the next one of the same type may be: whether a DateTime has a
    /// zone is in its value. If it is so for all objects, somebody has made a mistake.
    /// </summary>
    Other,

    /// <summary>No value of this type can ever be what is wanted, whatever the object. Only the type of the field may say so.</summary>
    Never,
}

/// <summary>A number as it is written, without any rounding: the digits, and how many zeros follow or places are behind the point.</summary>
internal readonly record struct Exact(BigInteger Digits, int Exponent)
{
    private const int MaxLength = 400, MaxExponent = 10_000;

    public bool IsWhole => Exponent >= 0;

    /// <summary>Decimal like in JSON, or hexadecimal after 0x. Null for anything else.</summary>
    public static Exact? Of(string text)
    {
        bool isNegative = text.StartsWith('-');
        ReadOnlySpan<char> rest = text.AsSpan(isNegative ? 1 : 0);
        if (rest.Length is 0 or > MaxLength)
            return null;
        int exponent = 0;
        BigInteger digits;
        if (rest.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            // the zero keeps the first digit from being a sign
            if (rest.Length == 2 || !BigInteger.TryParse($"0{rest[2..]}", NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out digits))
                return null;
        }
        else
        {
            if (rest.IndexOfAny('e', 'E') is >= 0 and int mark)
            {
                if (!int.TryParse(rest[(mark + 1)..], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out exponent)
                    || exponent is < -MaxExponent or > MaxExponent)
                    return null;
                rest = rest[..mark];
            }
            int point = rest.IndexOf('.');
            string all = point < 0 ? rest.ToString() : string.Concat(rest[..point], rest[(point + 1)..]);
            if (all.Length == 0 || point == 0 || point == rest.Length - 1 || !all.All(char.IsAsciiDigit))
                return null;
            if (point >= 0)
                exponent -= rest.Length - point - 1;
            digits = BigInteger.Parse(all, CultureInfo.InvariantCulture);
        }
        return Of(isNegative ? -digits : digits, exponent);
    }

    /// <summary>1.70 and 1.7 are the same number, and so are 10 and 1e1.</summary>
    public static Exact Of(BigInteger digits, int exponent = 0)
    {
        if (digits.IsZero)
            return new Exact(digits, 0);
        while (BigInteger.Remainder(digits, 10).IsZero)
        {
            digits /= 10;
            exponent++;
        }
        return new Exact(digits, exponent);
    }

    /// <summary>The whole number that it is.</summary>
    public BigInteger Whole => Digits * BigInteger.Pow(10, Exponent);
}

/// <summary>
/// What somebody wants a value to be. Everything fits the way in which this tool itself writes it, and is compared
/// by what it means, so that 7.7 fits a decimal of 7.70.
/// </summary>
internal sealed partial class ObjectsWanted
{
    private const int MaxNames = 32;

    private readonly JsonElement _value;
    private readonly string? _text;             // null for what is no text
    private readonly string _digits = "";
    private readonly Exact? _number;

    public ObjectsWanted(JsonElement value)
    {
        _value = value;
        if (value.ValueKind == JsonValueKind.String)
            _text = Args.Characters(value, "where");
        if (value.ValueKind == JsonValueKind.Number || _text is not null)
            _number = Exact.Of(_digits = _text ?? value.GetRawText());
    }

    /// <summary>How much of a text has to be read to compare it.</summary>
    public int Length => _text?.Length ?? 0;

    private bool IsNull => _value.ValueKind == JsonValueKind.Null;

    /// <summary>The object that is meant, if it is one: as the answers write an address, "0x1f2a3b4c5d0".</summary>
    public ulong Address => _text?.StartsWith("0x", StringComparison.OrdinalIgnoreCase) == true && _number is { IsWhole: true } number
        && number.Whole <= ulong.MaxValue ? (ulong)number.Whole : 0;

    /// <param name="why">For <see cref="Fit.Never"/> and <see cref="Fit.Other"/>, what the value can be.</param>
    public Fit Compare(Found found, ObjectsLook look, out string why)
    {
        why = "";
        if (found.IsMissing || found.Kind == Found.InWindow)
            return Fit.Unknown;
        if (found.Kind == Found.Null)
            return IsNull ? Fit.Yes : Fit.Null;
        Fit fit = IsNull ? (found.Address == 0 && !found.MayBeNull ? Fit.Never : Fit.No) : CompareAddress(found, CompareValue(found, look, out why));
        if (IsNull)
            why = "it is a value that is never null";
        return fit == Fit.Never && CanBeAnything(found, look) ? Fit.No : fit;
    }

    /// <summary>What was wanted, as somebody has written it.</summary>
    public override string ToString() => _text is null ? _value.GetRawText() : Text.Quote(_text);

    private Fit CompareValue(Found found, ObjectsLook look, out string why)
    {
        switch (found.Kind)
        {
            case Found.Text:
                why = "write a text";
                return _text is null ? Fit.Never : CompareText(found, _text);
            case "bool":
                why = "write true or false";
                bool? flag = _value.ValueKind is JsonValueKind.True or JsonValueKind.False ? _value.GetBoolean()
                    : _text is "true" or "false" ? _text == "true" : null;
                return flag is null ? Fit.Never : Is(found.Value is bool own && own == flag);
            case "char":
                why = "write one character, or its code as a number";
                int code = (int)found.More.First(m => m.Key == "code").Value!;
                if (_text is not null)
                    return _text.Length == 1 ? Is(_text[0] == code) : Fit.Never;
                return CompareWhole(code, ushort.MinValue, ushort.MaxValue);
            case "number":
                return CompareNumber(found.Value!, out why);
            case "enum":
                return CompareEnum(found, look, out why);
            case "pointer":
                why = "write an address, as a number or as a text like \"0x1f40\"";
                BigInteger limit = BigInteger.One << (int)(look.PointerSize * 8);
                if (_number is { IsWhole: true } address && address.Whole.Sign < 0 && address.Whole >= -limit / 2)
                    return Is(address.Whole + limit == Exact.Of((string)found.Value!)!.Value.Whole);
                return CompareWhole(Exact.Of((string)found.Value!)!.Value.Whole, 0, limit - 1);
            case "decimal":
                why = "write a number, or its digits as a text";
                return _number is Exact number ? Is(number == Exact.Of((string)found.Value!)) : Fit.Never;
            case "guid":
                why = "write it like \"01234567-89ab-cdef-0123-456789abcdef\"";
                return Guid.TryParse(_text, out Guid id) ? Is(id == Guid.Parse((string)found.Value!)) : Fit.Never;
            case "timespan":
                // ".NET" takes a single number for days, which nobody means
                why = "write it like \"00:01:30\", or \"2.00:01:30.5\" with days and parts of a second";
                return _text?.Contains(':') == true && TimeSpan.TryParseExact(_text, "c", CultureInfo.InvariantCulture, out TimeSpan span)
                    ? Is(span == TimeSpan.ParseExact((string)found.Value!, "c", CultureInfo.InvariantCulture)) : Fit.Never;
            case "datetime":
                return CompareDate(found, out why);
            default:
                why = "";
                if (found.Kind != Found.Struct && Address != 0)
                    return Is(found.Address == Address);
                why = found.Kind == Found.Struct ? "it has parts, so name one of them: Corner.X"
                    : "it is an object, so name one of its fields, or compare it with null or with the address of an object, like \"0x1f2a3b4c5d0\"";
                return Fit.Never;
        }
    }

    /// <summary>
    /// Whatever is an object of its own can also be meant by its address: a text, and a number or a struct in a box as well, whose
    /// values are compared otherwise.
    /// </summary>
    private Fit CompareAddress(Found found, Fit byValue)
    {
        if (Address == 0 || found.Address == 0)
            return byValue;
        return found.Address == Address ? Fit.Yes : byValue is Fit.Never or Fit.Other ? Fit.No : byValue;
    }

    private static Fit Is(bool isIt) => isIt ? Fit.Yes : Fit.No;

    private static Fit CompareText(Found found, string wanted)
    {
        if (found.More.First(m => m.Key == "length").Value is not int length || length != wanted.Length)
            return Fit.No;
        string there = found.Raw ?? (string)found.Value!;
        if (!wanted.StartsWith(there, StringComparison.Ordinal))
            return Fit.No;
        return there.Length == length ? Fit.Yes : Fit.Unknown;          // the rest could not be read
    }

    private Fit CompareWhole(BigInteger there, BigInteger least, BigInteger most) =>
        _number is { IsWhole: true } number && number.Whole >= least && number.Whole <= most ? Is(number.Whole == there) : Fit.Never;

    private Fit CompareNumber(object there, out string why)
    {
        why = "write a number, or its digits as a text";
        if (there is float or double or string)
        {
            // Those that are no numbers are written as texts.
            if (there is string || _text is "NaN" or "Infinity" or "-Infinity")
                return _text is not null && _number is null && _text is not ("NaN" or "Infinity" or "-Infinity") ? Fit.Never : Is(there as string == _text);
            if (_number is not Exact number)
                return Fit.Never;
            if (number == Exact.Of(Real.Of(there).ToString()!) || number == Exact.Of(new BigInteger(Convert.ToDouble(there, CultureInfo.InvariantCulture)))
                && Convert.ToDouble(there, CultureInfo.InvariantCulture) % 1 == 0)
                return Fit.Yes;
            // A whole number has to be this one, and not only the next that fits into the type. Of others nobody writes all digits.
            return number.IsWhole ? Fit.No
                : Is(there is float single ? float.Parse(_digits, NumberStyles.Float, CultureInfo.InvariantCulture) == single
                    : double.Parse(_digits, NumberStyles.Float, CultureInfo.InvariantCulture) == (double)there);
        }
        (BigInteger least, BigInteger most) = RangeOf(there);
        why = $"write a whole number from {least} to {most}, or its digits as a text, also in hexadecimal like \"0x1f\"";
        return CompareWhole(WholeOf(there), least, most);
    }

    private static BigInteger WholeOf(object number) => number is ulong large ? large : Convert.ToInt64(number, CultureInfo.InvariantCulture);

    private static (BigInteger Least, BigInteger Most) RangeOf(object number) => number switch
    {
        sbyte => (sbyte.MinValue, sbyte.MaxValue),
        byte => (byte.MinValue, byte.MaxValue),
        short => (short.MinValue, short.MaxValue),
        ushort => (ushort.MinValue, ushort.MaxValue),
        int => (int.MinValue, int.MaxValue),
        uint => (uint.MinValue, uint.MaxValue),
        long => (long.MinValue, long.MaxValue),
        _ => (ulong.MinValue, ulong.MaxValue),
    };

    /// <summary>By number, or by names as .NET writes them: several with commas between.</summary>
    private Fit CompareEnum(Found found, ObjectsLook look, out string why)
    {
        why = "write one of its names, or its number";
        if (found.Value is null or string)
            return Fit.Unknown;                             // no enum of C# is made of characters
        (BigInteger least, BigInteger most) = RangeOf(found.Value);
        if (_number is not null)
            return CompareWhole(WholeOf(found.Value), least, most);
        if (_text is null)
            return Fit.Never;
        if (found.EnumType is not ClrType type || look.MetadataOf(type.Module)?.EnumNames(type.MetadataToken) is not { } names)
            return Fit.Unknown;
        BigInteger all = most - least + 1;                  // how many numbers there are, a power of two
        BigInteger wanted = 0;
        foreach (string part in _text.Split(','))
        {
            (string Name, ulong Value) known = names.FirstOrDefault(n => n.Name == part.Trim());
            if (known.Name is null)
            {
                why = $"it has no {Text.Quote(part.Trim())}; its names are " + string.Join(", ", names.Take(MaxNames).Select(n => Text.Cut(n.Name)))
                    + (names.Count > MaxNames ? $" and {names.Count - MaxNames} more" : "");
                return Fit.Never;
            }
            wanted |= known.Value % all;
        }
        return Is(wanted == (WholeOf(found.Value) + all) % all);
    }

    [GeneratedRegex(@"^(\d{4}-\d\d-\d\d)(?:[T ](\d\d:\d\d(?::\d\d(?:\.\d{1,7})?)?))?(Z|[+-]\d\d:\d\d)?$", RegexOptions.CultureInvariant)]
    private static partial Regex DateForm { get; }

    /// <summary>
    /// A time without a zone means what the clock shows, and one with a zone means the moment. The zone of the target
    /// is not known here, so a local time is no moment.
    /// </summary>
    private Fit CompareDate(Found found, out string why)
    {
        why = "write it like \"2026-01-31T12:30:00\", or only the day; Z or an offset can follow";
        Match form = DateForm.Match(_text ?? "");
        string there = (string)found.Value!, zone = form.Groups[3].Value;
        if (!form.Success || !DateTime.TryParse($"{form.Groups[1].Value}T{(form.Groups[2].Success ? form.Groups[2].Value : "00:00")}",
                CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTime clock))
            return Fit.Never;
        Match own = DateForm.Match(there);
        DateTime shown = DateTime.Parse($"{own.Groups[1].Value}T{own.Groups[2].Value}", CultureInfo.InvariantCulture);
        if (zone.Length == 0)
            return Is(clock == shown);
        if (!TryOffset(zone, out TimeSpan wantedOffset))
            return Fit.Never;
        if (!own.Groups[3].Success || !TryOffset(own.Groups[3].Value, out TimeSpan ownOffset))
        {
            why = "none of the times there has a zone, so write it without Z or an offset";
            return Fit.Other;
        }
        return Is(clock.Ticks - wantedOffset.Ticks == shown.Ticks - ownOffset.Ticks);
    }

    private static bool TryOffset(string zone, out TimeSpan offset)
    {
        offset = default;
        if (zone == "Z")
            return true;
        bool ok = TimeSpan.TryParseExact(zone[1..], @"hh\:mm", CultureInfo.InvariantCulture, out offset);
        if (zone[0] == '-')
            offset = -offset;
        return ok;
    }

    /// <summary>
    /// Whether the next object can have a value of quite another kind there: the field is declared as object, as an
    /// interface or the like. Then nothing that is wanted is a mistake.
    /// </summary>
    private static bool CanBeAnything(Found found, ObjectsLook look)
    {
        if (found.Declared is not string declared)
            return false;
        string key = ObjectsNames.Key(declared);
        if (key is "System.Object" or "System.ValueType" or "System.Enum")
            return true;
        for (ClrType? level = found.ObjectType; level is not null; level = level.BaseType)
        {
            if (look.NameOf(level) is string name && ObjectsNames.Key(name) == key)
                return false;
        }
        return found.Kind != Found.Text || key != "System.String";
    }
}

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>One step of a path.</summary>
/// <param name="Text">As it was written, with the dot or the brackets, for messages.</param>
/// <param name="Name">Of a field, or the text between quotes.</param>
/// <param name="Numbers">Between brackets.</param>
internal sealed record Step(StepKind Kind, string Text, string Name, long[] Numbers);

internal enum StepKind { Name, Quoted, Index, All }

/// <summary>
/// A path as somebody writes it: <c>App.MainWindow._items[3].Name</c>, <c>@0x1a2b30.Next["key"]</c>. Where the
/// type ends and the fields begin does not show in the text; it takes the types of the target to tell.
/// </summary>
internal sealed class ObjectsPath
{
    private const int MaxLength = 4096, MaxSteps = 256;

    private readonly string _text;
    private int _at;

    private ObjectsPath(string text) => _text = text;

    /// <summary>The start when it is an object.</summary>
    public ulong Address { get; private set; }

    /// <summary>Of the start, before an exclamation mark: a module or an application domain.</summary>
    public string Module { get; private set; } = "";

    /// <summary>The same when there is no such module or domain. It is then taken for a part of the type's name.</summary>
    public string UnknownModule { get; private set; } = "";

    /// <summary>All steps; without an address the first ones are the name of a type.</summary>
    public List<Step> Steps { get; } = [];

    /// <param name="isPlace">Whether a module or a domain is called so. Without it no path can name one.</param>
    public static ObjectsPath Parse(string text, Func<string, bool>? isPlace = null) => Parse(text, isRelative: false, isPlace);

    /// <summary>A path that starts at an object that is known already.</summary>
    public static ObjectsPath ParseRelative(string text) => Parse(text, isRelative: true, null);

    private static ObjectsPath Parse(string text, bool isRelative, Func<string, bool>? isPlace)
    {
        text = text.Trim();
        if (text.Length is 0 or > MaxLength)
            throw new OpException("bad_arg", $"a path has 1 to {MaxLength} characters", "like App.MainWindow._items[3].Name");
        var path = new ObjectsPath(text);
        if (!isRelative && text[0] == '@')
            path.ReadAddress();
        else if (!isRelative && isPlace is not null && ObjectsTypes.Split(text, isPlace) is var (place, rest, unknown))
            (path.Module, path._at, path.UnknownModule) = (place, text.Length - rest.Length, unknown);
        bool isFirst = path.Address == 0;
        while (path._at < text.Length || isFirst)
        {
            path.Steps.Add(path.ReadStep(isFirst));
            isFirst = false;
            if (path.Steps.Count > MaxSteps)
                throw path.Wrong($"it has more than {MaxSteps} steps");
        }
        if (path.Steps.FindIndex(s => s.Kind == StepKind.All) is >= 0 and int all && all != path.Steps.Count - 1)
            throw path.Wrong("[*] is the last step of a path");
        return path;
    }

    /// <summary>
    /// For steps that name a field: how many classes, from that of the object up, are passed over, because the field that is
    /// meant is hidden by another one of the same name.
    /// </summary>
    public IReadOnlyDictionary<int, int> Passed { get; private set; } = new Dictionary<int, int>();

    /// <summary>The same path, but at one step it goes to a field of a class further up.</summary>
    public ObjectsPath Passing(int step, int classes)
    {
        var path = new ObjectsPath(_text) { Address = Address, Module = Module, UnknownModule = UnknownModule };
        path.Steps.AddRange(Steps);
        path.Passed = new Dictionary<int, int>(Passed) { [step] = classes };
        return path;
    }

    /// <summary>The path up to a step.</summary>
    public string UpTo(int steps)
    {
        string start = Address != 0 ? "@" + Pry.ClrHost.Text.Hex(Address) : Module.Length != 0 ? Module + "!" : "";
        return start + string.Concat(Steps.Take(steps).Select((s, i) => i == 0 && Address == 0 ? s.Text.TrimStart('.') : s.Text));
    }

    private OpException Wrong(string why) => new("bad_arg", $"the path is wrong at character {_at + 1}: {why}",
        "a path is Type.field.field[3][\"key\"], or @0x1a2b30.field for an object");

    private void ReadAddress()
    {
        int end = _text.IndexOfAny(['.', '[']) is >= 0 and int found ? found : _text.Length;
        string address = _text[1..end].Trim();
        if (!address.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
            || !ulong.TryParse(address.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out ulong value) || value == 0)
            throw Wrong("after @ comes the address of an object, like @0x1a2b30");
        Address = value;
        _at = end;
    }

    private Step ReadStep(bool isFirst)
    {
        int start = _at;
        if (_text[_at] == '[' && !isFirst)
            return ReadBrackets();
        if (!isFirst && _text[_at++] != '.')
            throw Wrong("a dot or a bracket has to come next");
        string name = ReadName();
        return new Step(StepKind.Name, _text[start.._at], name, []);
    }

    /// <summary>A name ends at a dot or bracket that is not between angle brackets.</summary>
    private string ReadName()
    {
        int start = _at, depth = 0;
        for (; _at < _text.Length; _at++)
        {
            char c = _text[_at];
            if (depth == 0 && c == '[' && _text.AsSpan(_at).StartsWith("[[") && _text.AsSpan(start, _at - start).Contains('`'))
            {
                SkipList();             // reflection writes Box`1[[System.Int32, mscorlib]]
                _at--;
                continue;
            }
            if (depth == 0 && c is '.' or '[')
                break;
            if (c == '<')
                depth++;
            else if (c == '>' && depth > 0)
                depth--;
        }
        string name = _text[start.._at].Trim();
        if (depth != 0)
            throw Wrong("a '<' is not closed; a name with such a character can be written as [\"name\"]");
        return name.Length != 0 ? name : throw Wrong("a name is missing");
    }

    private void SkipList()
    {
        int depth = 0;
        for (; _at < _text.Length; _at++)
        {
            if (_text[_at] == '[')
                depth++;
            else if (_text[_at] == ']' && --depth == 0)
            {
                _at++;
                return;
            }
        }
        throw Wrong("a '[' is not closed");
    }

    private Step ReadBrackets()
    {
        int start = _at++;
        Skip();
        if (_at < _text.Length && _text[_at] is '"' or '\'')
        {
            string key = ReadQuoted();
            Close();
            return new Step(StepKind.Quoted, _text[start.._at], key, []);
        }
        if (_at < _text.Length && _text[_at] == '*')
        {
            _at++;
            Close();
            return new Step(StepKind.All, "[*]", "", []);
        }
        int end = _text.IndexOf(']', _at);
        if (end < 0)
            throw Wrong("a '[' is not closed");
        var numbers = new List<long>();
        foreach (string part in _text[_at..end].Split(','))
            numbers.Add(ReadNumber(part.Trim()));
        _at = end + 1;
        return new Step(StepKind.Index, _text[start.._at], "", numbers.ToArray());
    }

    private long ReadNumber(string text)
    {
        if (long.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out long number))
            return number;
        if (text.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
            && ulong.TryParse(text.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out ulong hex))
            return (long)hex;
        if (ulong.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out ulong large))
            return (long)large;         // compared by its 64 bits
        throw Wrong("between brackets is a number, a text in quotes, or *");
    }

    private string ReadQuoted()
    {
        char quote = _text[_at++];
        var text = new StringBuilder();
        for (; _at < _text.Length; _at++)
        {
            char c = _text[_at];
            if (c == quote)
            {
                _at++;
                return text.ToString();
            }
            if (c == '\\' && _at + 1 < _text.Length && _text[_at + 1] is '\\' or '"' or '\'')
                c = _text[++_at];
            text.Append(c);
        }
        throw Wrong("a quote is not closed");
    }

    private void Skip()
    {
        while (_at < _text.Length && _text[_at] == ' ')
            _at++;
    }

    private void Close()
    {
        Skip();
        if (_at >= _text.Length || _text[_at++] != ']')
            throw Wrong("a ']' is missing");
    }
}

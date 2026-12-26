using System;
using System.Collections.Generic;
using System.Reflection;
using System.Text.Json;

namespace Pry.ClrHost;

/// <summary>Something that pry can call. Each lives in a file of its own in Ops/ and is found by itself.</summary>
internal interface IOp
{
    string Name { get; }

    /// <summary>
    /// The <c>data</c> of the RESULT. Reads may be refused or end at any point: an op hands over what it has
    /// by then, see <see cref="Session.Attempt"/>. OpException is a refusal.
    /// </summary>
    object Run(Session s, JsonElement args);
}

/// <summary>A refusal with the kind and hint that belong in the answer.</summary>
internal sealed class OpException(string kind, string error, string hint = "") : Exception(error)
{
    public string Kind => kind;

    public string Hint => hint;
}

/// <summary>All ops of this program.</summary>
internal sealed class OpTable
{
    private readonly Dictionary<string, IOp> _ops = new();

    public OpTable(params IOp[] more)
    {
        foreach (IOp op in more)
            _ops.Add(op.Name, op);
        foreach (Type type in Assembly.GetExecutingAssembly().GetTypes())
        {
            if (type is { IsClass: true, IsAbstract: false } && type.IsAssignableTo(typeof(IOp)))
            {
                var op = (IOp)Activator.CreateInstance(type)!;
                _ops.Add(op.Name, op);
            }
        }
    }

    public IEnumerable<string> Names => _ops.Keys;

    public IOp Get(string name) =>
        _ops.TryGetValue(name, out IOp? op) ? op : throw new OpException("bad_arg", $"unknown op '{Text.Cut(name)}'");
}

using System;
using System.Globalization;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>
/// What a WinForms control says about its text. As soon as a control has a window, WinForms hands the text
/// to Windows and keeps none, so the empty field of a control that shows something is not its text.
/// </summary>
internal sealed class ObjectsControls(ObjectsLook look, ObjectsValues values)
{
    private const string Held = "the control has a window, and Windows holds its text: null here does not mean that it is empty";

    public static bool IsControl(ClrType? type)
    {
        for (; type is not null; type = type.BaseType)
        {
            if (type.Name == "System.Windows.Forms.Control")
                return true;
        }
        return false;
    }

    /// <summary>Whether a field is the one for the text of a control.</summary>
    public static bool IsText(ClrField field) => field.Name is "text" or "_text" && field.ContainingType.Name == "System.Windows.Forms.Control";

    /// <summary>The text of a control as far as the program itself knows it; null when this is no control.</summary>
    public Found? TextOf(Found control)
    {
        if (control.ObjectType is not ClrType type || !IsControl(type)
            || values.Field(control.Address, type, "_text", "text") is not Found text)
            return null;
        if (text.IsMissing)
            return text;
        long failures = look.Reader.Failures;
        if (WindowOf(control) is not ulong window)
        {
            look.Reader.MissUnlessExplained(failures);
            return text.Kind == Found.Null ? ObjectsValues.Missing("System.String", "it could not be read whether the control has a window, which would hold the text") : text;
        }
        if (window == 0)
        {
            text.Note = text.Kind == Found.Null ? "the control has no window yet, and no text was set" : null;
            return text;
        }
        if (text.Kind != Found.Null)
        {
            text.Note = "the control has a window too, which may show another text";
            return text.With("hwnd", Text.Hex(window));
        }
        return new Found { Kind = Found.InWindow, Type = "System.String", Note = Held }.With("hwnd", Text.Hex(window));
    }

    /// <summary>For the row of the field itself: null is what is in there, but not what somebody wants to know.</summary>
    public void Explain(Found field, Found control)
    {
        if (field.Kind == Found.Null && WindowOf(control) is > 0 and ulong window)
        {
            field.Note = Held;
            field.With("hwnd", Text.Hex(window));
        }
    }

    /// <summary>What to say about a control next to its fields.</summary>
    public Row? Describe(Found control)
    {
        if (TextOf(control) is not Found text)
            return null;
        return text.Into(new Row().Set("hwnd", WindowOf(control) is ulong window and not 0 ? Text.Hex(window) : null));
    }

    /// <summary>The handle of a control's window; 0 when it has none, null when that cannot be read.</summary>
    private ulong? WindowOf(Found control)
    {
        Found? window = values.Field(control.Address, control.ObjectType!, "_window", "window");
        if (window?.Kind != Found.Object)
            return window?.Kind == Found.Null ? 0 : null;
        Found? handle = values.Field(window.Address, window.ObjectType!, "<HWND>k__BackingField", "_handle", "handle");
        if (handle?.Kind == Found.Struct)
        {
            foreach ((_, Func<Found> read) in values.FieldsOf(handle))
            {
                handle = read();
                break;
            }
        }
        return handle?.Value is string text && text.StartsWith("0x", StringComparison.Ordinal)
            && ulong.TryParse(text.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out ulong value) ? value : null;
    }
}

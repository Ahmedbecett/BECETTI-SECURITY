using System.ComponentModel.DataAnnotations;
using System.Globalization;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Becetti.Security.Api.Models;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace Becetti.Security.Api.Services;

public sealed record PolicyDocumentParseResult(PolicyDocument? Document, string? Format, IReadOnlyList<string> Errors);

/// <summary>
/// Reads and writes endpoint policies as documents (JSON or YAML). The document is turned into a
/// plain JSON tree first, so both formats go through exactly the same strict binding and the same
/// validation as a policy created through the console API:
///  * unknown keys are refused instead of ignored;
///  * duplicate keys are refused instead of silently taking the last one;
///  * YAML anchors, aliases and tags are refused (a policy is data, not a program);
///  * size, depth and node count are bounded.
/// </summary>
public static class PolicyDocumentService
{
    public const int MaxDocumentBytes = 64 * 1024;
    private const int MaxDepth = 16;
    private const int MaxNodes = 5000;

    private static readonly JsonSerializerOptions Strict = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };

    private static readonly JsonSerializerOptions Indented = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = true
    };

    public static PolicyDocumentParseResult Parse(string? text, string? format)
    {
        if (string.IsNullOrWhiteSpace(text))
            return Fail(null, "The document is empty.");
        if (Encoding.UTF8.GetByteCount(text) > MaxDocumentBytes)
            return Fail(null, $"The document is larger than {MaxDocumentBytes / 1024} KiB.");

        var requested = string.IsNullOrWhiteSpace(format) ? "auto" : format.Trim().ToLowerInvariant();
        var resolved = requested switch
        {
            "json" => "json",
            "yaml" => "yaml",
            "auto" => text.TrimStart().StartsWith('{') ? "json" : "yaml",
            _ => null
        };
        if (resolved is null)
            return Fail(null, "Format must be auto, json or yaml.");

        var errors = new List<string>();
        JsonNode? node = null;
        try
        {
            node = resolved == "json" ? ParseJson(text) : ParseYaml(text, errors);
        }
        catch (Exception ex) when (ex is JsonException or YamlException or ArgumentException or InvalidOperationException)
        {
            errors.Add(ex.Message);
        }

        if (errors.Count > 0)
            return new PolicyDocumentParseResult(null, resolved, errors);
        if (node is null)
            return Fail(resolved, "The document is empty.");
        if (node is not JsonObject)
            return Fail(resolved, "The document must be a mapping with apiVersion, kind, metadata and spec.");

        PolicyDocument? document;
        try
        {
            document = node.Deserialize<PolicyDocument>(Strict);
        }
        catch (JsonException ex)
        {
            return Fail(resolved, ex.Message);
        }

        if (document is null)
            return Fail(resolved, "The document is empty.");

        Validate(document, errors);
        return errors.Count > 0
            ? new PolicyDocumentParseResult(null, resolved, errors)
            : new PolicyDocumentParseResult(document, resolved, Array.Empty<string>());
    }

    public static string ToJson(PolicyDocument document) => JsonSerializer.Serialize(document, Indented);

    public static string ToYaml(PolicyDocument document)
    {
        var serializer = new SerializerBuilder()
            .WithNamingConvention(CamelCaseNamingConvention.Instance)
            .ConfigureDefaultValuesHandling(DefaultValuesHandling.OmitNull)
            .Build();
        return serializer.Serialize(document);
    }

    public static PolicyDocument FromPolicy(DevicePolicy policy) => new()
    {
        ApiVersion = PolicyDocument.CurrentApiVersion,
        Kind = PolicyDocument.PolicyKind,
        Metadata = new PolicyDocumentMetadata { Name = policy.Name, Default = policy.IsDefault },
        Spec = PolicyService.Deserialize(policy.SettingsJson)
    };

    // ------------------------------- validation -------------------------------

    private static void Validate(PolicyDocument document, List<string> errors)
    {
        if (!string.Equals(document.ApiVersion, PolicyDocument.CurrentApiVersion, StringComparison.Ordinal))
            errors.Add($"apiVersion must be '{PolicyDocument.CurrentApiVersion}'.");
        if (!string.Equals(document.Kind, PolicyDocument.PolicyKind, StringComparison.Ordinal))
            errors.Add($"kind must be '{PolicyDocument.PolicyKind}'.");

        ValidateObject(document, null, errors);
        if (document.Spec is null)
            return;

        var settingsError = PolicyService.ValidateSettings(document.Spec);
        if (settingsError is not null)
            errors.Add("spec: " + settingsError);
    }

    /// <summary>
    /// Data annotations on the document and on its nested objects (metadata, spec). The binder does
    /// not run them for a document read outside the MVC pipeline, so they are run here.
    /// </summary>
    private static void ValidateObject(object? model, string? prefix, List<string> errors)
    {
        if (model is null)
            return;

        var results = new List<ValidationResult>();
        if (!Validator.TryValidateObject(model, new ValidationContext(model), results, validateAllProperties: true))
        {
            foreach (var result in results)
            {
                var members = string.Join(", ", result.MemberNames.Select(Camel));
                errors.Add(string.IsNullOrEmpty(members)
                    ? $"{(prefix is null ? string.Empty : prefix)}: {result.ErrorMessage}"
                    : $"{prefix}{members}: {result.ErrorMessage}");
            }
        }

        foreach (var property in model.GetType().GetProperties(BindingFlags.Public | BindingFlags.Instance))
        {
            if (!property.CanRead || property.GetIndexParameters().Length > 0)
                continue;
            var type = property.PropertyType;
            if (type.IsValueType || type == typeof(string) || typeof(System.Collections.IEnumerable).IsAssignableFrom(type))
                continue;
            ValidateObject(property.GetValue(model), prefix + Camel(property.Name) + ".", errors);
        }
    }

    private static string Camel(string name) =>
        string.IsNullOrEmpty(name) ? name : char.ToLowerInvariant(name[0]) + name[1..];

    private static PolicyDocumentParseResult Fail(string? format, params string[] errors) => new(null, format, errors);

    // ------------------------------- JSON -------------------------------

    private static JsonNode? ParseJson(string text) => JsonNode.Parse(text, documentOptions: new JsonDocumentOptions
    {
        CommentHandling = JsonCommentHandling.Disallow,
        AllowTrailingCommas = false,
        MaxDepth = MaxDepth
    });

    // ------------------------------- YAML -------------------------------

    private static JsonNode? ParseYaml(string text, List<string> errors)
    {
        var events = new List<ParsingEvent>();
        var parser = new Parser(new StringReader(text));
        while (parser.MoveNext())
            events.Add(parser.Current!);

        var index = 0;
        while (index < events.Count && events[index] is not DocumentStart)
            index++;
        if (index >= events.Count)
        {
            errors.Add("The document is empty.");
            return null;
        }

        index++;
        while (index < events.Count && events[index] is Comment)
            index++;
        if (index >= events.Count || events[index] is DocumentEnd or StreamEnd)
        {
            errors.Add("The document is empty.");
            return null;
        }

        var budget = MaxNodes;
        var node = Build(events, ref index, 0, errors, ref budget);

        for (var i = index; i < events.Count; i++)
        {
            if (events[i] is DocumentStart)
            {
                errors.Add("Only one document is accepted.");
                return null;
            }
        }

        return node;
    }

    private static JsonNode? Build(IReadOnlyList<ParsingEvent> events, ref int index, int depth, List<string> errors, ref int budget)
    {
        if (depth > MaxDepth)
        {
            errors.Add($"The document is nested more than {MaxDepth} levels deep.");
            return null;
        }

        while (index < events.Count && events[index] is Comment)
            index++;
        if (index >= events.Count)
        {
            errors.Add("The document ends unexpectedly.");
            return null;
        }

        if (--budget < 0)
        {
            errors.Add($"The document has more than {MaxNodes} nodes.");
            return null;
        }

        switch (events[index])
        {
            case Scalar scalar:
                if (HasTag(scalar.Tag))
                {
                    errors.Add($"YAML tags are not supported ('{scalar.Tag}').");
                    return null;
                }
                index++;
                return ScalarNode(scalar);

            case MappingStart mapping:
                if (HasTag(mapping.Tag))
                {
                    errors.Add($"YAML tags are not supported ('{mapping.Tag}').");
                    return null;
                }
                index++;
                var map = new JsonObject();
                var seen = new HashSet<string>(StringComparer.Ordinal);
                while (index < events.Count && events[index] is not MappingEnd)
                {
                    while (index < events.Count && events[index] is Comment)
                        index++;
                    if (index < events.Count && events[index] is MappingEnd)
                        break;
                    if (index >= events.Count || events[index] is not Scalar key)
                    {
                        errors.Add("Only string keys are supported.");
                        return null;
                    }
                    index++;
                    var name = key.Value ?? string.Empty;
                    if (!seen.Add(name))
                    {
                        errors.Add($"Duplicate key '{name}'.");
                        return null;
                    }
                    var value = Build(events, ref index, depth + 1, errors, ref budget);
                    if (errors.Count > 0)
                        return null;
                    map[name] = value;
                }
                if (index >= events.Count)
                {
                    errors.Add("The document ends unexpectedly.");
                    return null;
                }
                index++; // MappingEnd
                return map;

            case SequenceStart sequence:
                if (HasTag(sequence.Tag))
                {
                    errors.Add($"YAML tags are not supported ('{sequence.Tag}').");
                    return null;
                }
                index++;
                var array = new JsonArray();
                while (index < events.Count && events[index] is not SequenceEnd)
                {
                    var item = Build(events, ref index, depth + 1, errors, ref budget);
                    if (errors.Count > 0)
                        return null;
                    array.Add(item);
                }
                if (index >= events.Count)
                {
                    errors.Add("The document ends unexpectedly.");
                    return null;
                }
                index++; // SequenceEnd
                return array;

            case AnchorAlias alias:
                errors.Add($"YAML anchors and aliases are not supported ('{alias.Value}').");
                return null;

            default:
                errors.Add($"Unsupported YAML node '{events[index].GetType().Name}'.");
                return null;
        }
    }

    /// <summary>
    /// A node with an explicit tag is refused: tags change how a YAML reader interprets a node, and
    /// a policy document is plain data. An untagged node has an empty tag; "!" and "?" say nothing.
    /// </summary>
    private static bool HasTag(TagName tag) => !tag.IsEmpty && !tag.IsNonSpecific;

    /// <summary>
    /// YAML 1.2 core-schema typing for plain scalars: null, true/false, integers and floats become
    /// JSON values; everything else, and every quoted scalar, stays a string.
    /// </summary>
    private static JsonNode? ScalarNode(Scalar scalar)
    {
        var value = scalar.Value ?? string.Empty;
        if (scalar.Style != ScalarStyle.Plain)
            return JsonValue.Create(value);
        if (value.Length == 0 || value == "~" || value.Equals("null", StringComparison.OrdinalIgnoreCase))
            return null;
        if (value is "true" or "True" or "TRUE")
            return JsonValue.Create(true);
        if (value is "false" or "False" or "FALSE")
            return JsonValue.Create(false);
        if (long.TryParse(value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var integer))
            return JsonValue.Create(integer);
        if (double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out var number) &&
            !double.IsInfinity(number) && !double.IsNaN(number))
            return JsonValue.Create(number);
        return JsonValue.Create(value);
    }
}

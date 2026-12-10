using System.ComponentModel.DataAnnotations;

namespace Becetti.Security.Api.Models;

/// <summary>The part of a policy document that is not endpoint settings.</summary>
public sealed class PolicyDocumentMetadata
{
    [Required, MinLength(2), MaxLength(128)]
    public string Name { get; set; } = string.Empty;

    /// <summary>Whether the policy is the tenant default for endpoints without a direct assignment.</summary>
    public bool Default { get; set; }

    [MaxLength(500)]
    public string? Description { get; set; }
}

/// <summary>
/// A complete endpoint policy in document form. The same shape is accepted as JSON and as YAML,
/// so a fleet's policy can be kept in a repository and applied through the API. Property names are
/// camelCase in both formats and unknown keys are refused, so a typo never silently does nothing.
/// </summary>
public sealed class PolicyDocument
{
    public const string CurrentApiVersion = "becetti.security/v1";
    public const string PolicyKind = "EndpointPolicy";

    [Required]
    public string ApiVersion { get; set; } = string.Empty;

    [Required]
    public string Kind { get; set; } = string.Empty;

    [Required]
    public PolicyDocumentMetadata Metadata { get; set; } = new();

    [Required]
    public PolicySettingsDto Spec { get; set; } = new();
}

public sealed class ImportPolicyDocumentRequest
{
    /// <summary>The document text: JSON or YAML.</summary>
    [Required, MinLength(1), MaxLength(65536)]
    public string Document { get; set; } = string.Empty;

    /// <summary>json | yaml | auto (the default: detected from the first character).</summary>
    [RegularExpression("^(?i)(auto|json|yaml)$", ErrorMessage = "Format must be auto, json or yaml.")]
    public string? Format { get; set; }

    /// <summary>Validate and show what would be stored without storing anything.</summary>
    public bool DryRun { get; set; }
}

public sealed class PolicyDocumentResult
{
    /// <summary>False for a dry run: the policy was validated but nothing was stored.</summary>
    public bool Applied { get; set; }

    /// <summary>json | yaml - the format the document was read as.</summary>
    public string Format { get; set; } = string.Empty;

    public PolicyResponse Policy { get; set; } = new();
}

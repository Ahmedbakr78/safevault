using System.ComponentModel.DataAnnotations;

namespace SafeVault.Models;

/// <summary>A registered user with a hashed password and a role.</summary>
public class User
{
    public int Id { get; set; }

    [Required, StringLength(30, MinimumLength = 3)]
    public string Username { get; set; } = "";

    [Required]
    public string PasswordHash { get; set; } = "";

    [Required]
    public string Salt { get; set; } = "";

    /// <summary>"Admin" or "User".</summary>
    [Required, StringLength(10)]
    public string Role { get; set; } = "User";
}

/// <summary>An item stored in a user's private vault.</summary>
public class VaultItem
{
    public int Id { get; set; }
    public int OwnerId { get; set; }

    [Required, StringLength(80, MinimumLength = 1)]
    public string Title { get; set; } = "";

    [Required, StringLength(500)]
    public string Content { get; set; } = "";

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}

/// <summary>Registration / login payload with validation rules.</summary>
public class AuthInput
{
    [Required(ErrorMessage = "Username is required.")]
    [RegularExpression("^[a-zA-Z0-9_]{3,30}$",
        ErrorMessage = "Username must be 3-30 characters and contain only letters, digits or underscores.")]
    public string Username { get; set; } = "";

    [Required(ErrorMessage = "Password is required.")]
    [StringLength(128, MinimumLength = 8, ErrorMessage = "Password must be at least 8 characters.")]
    public string Password { get; set; } = "";

    public List<string> Validate()
    {
        var results = new List<ValidationResult>();
        Validator.TryValidateObject(this, new ValidationContext(this), results, validateAllProperties: true);
        return results.Select(x => x.ErrorMessage ?? "Invalid value.").ToList();
    }
}

public class VaultInput
{
    [Required(ErrorMessage = "Title is required.")]
    [StringLength(80, MinimumLength = 1)]
    public string Title { get; set; } = "";

    [Required(ErrorMessage = "Content is required.")]
    [StringLength(500)]
    public string Content { get; set; } = "";

    public List<string> Validate()
    {
        var results = new List<ValidationResult>();
        Validator.TryValidateObject(this, new ValidationContext(this), results, validateAllProperties: true);
        return results.Select(x => x.ErrorMessage ?? "Invalid value.").ToList();
    }
}

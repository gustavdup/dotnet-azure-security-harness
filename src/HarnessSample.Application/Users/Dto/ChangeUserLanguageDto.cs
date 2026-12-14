using System.ComponentModel.DataAnnotations;

namespace HarnessSample.Users.Dto;

public class ChangeUserLanguageDto
{
    [Required]
    public string LanguageName { get; set; }
}
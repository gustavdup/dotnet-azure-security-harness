using HarnessSample.Configuration.Dto;
using System.Threading.Tasks;

namespace HarnessSample.Configuration;

public interface IConfigurationAppService
{
    Task ChangeUiTheme(ChangeUiThemeInput input);
}

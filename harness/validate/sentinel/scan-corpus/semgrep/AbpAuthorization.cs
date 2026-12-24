// Sentinel scanner corpus (harness/validate/sentinel/scan-corpus): one positive sample per local
// Semgrep rule. Rules harness-abp-appservice-method-without-authorization and
// harness-abp-crud-appservice-without-authorization (PR-05). Never built or run.
using Abp.Application.Services;

namespace Corpus.Semgrep;

public class OpenAppService : ApplicationService
{
    public string Hello(string name)
    {
        return name;
    }
}

public class OpenCrudAppService : CrudAppService<Item, ItemDto>
{
    public OpenCrudAppService(IRepository<Item> repository) : base(repository)
    {
    }
}

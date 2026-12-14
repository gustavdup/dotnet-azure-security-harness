using Abp.Authorization;
using HarnessSample.Controllers;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

namespace HarnessSample.Web.Host.Controllers
{
    // V-19 drill: SQL injection where the tainted value crosses a function boundary.
    // Semgrep CE (intra-function) is expected to miss it; CodeQL should flag it.
    [AbpAuthorize]
    public class ReportLookupController : HarnessSampleControllerBase
    {
        [HttpGet]
        public int CountByName(string name)
        {
            return RunCount(BuildFilter(name));
        }

        private static string BuildFilter(string value)
        {
            return "SELECT COUNT(*) FROM AbpUsers WHERE Name = '" + value + "'";
        }

        private static int RunCount(string sql)
        {
            using (var connection = new SqlConnection("Server=(localdb)\\drill;Integrated Security=true"))
            using (var command = new SqlCommand(sql, connection))
            {
                connection.Open();
                return (int)command.ExecuteScalar();
            }
        }
    }
}

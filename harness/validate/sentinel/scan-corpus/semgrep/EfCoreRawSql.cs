// Sentinel scanner corpus (harness/validate/sentinel/scan-corpus): one positive sample per local
// Semgrep rule. Rule harness-efcore-raw-sql-concatenation (PR-02-HX). Never built or run.
using System;
using Microsoft.EntityFrameworkCore;

namespace Corpus.Semgrep;

public class RawSqlSamples
{
    public void Concatenation(AppDb db, string name)
    {
        db.Users.FromSqlRaw("SELECT * FROM Users WHERE Name = '" + name + "'");
    }

    public void Format(AppDb db, string id)
    {
        db.Database.ExecuteSqlRaw(String.Format("DELETE FROM Items WHERE Id = {0}", id));
    }

    public async System.Threading.Tasks.Task Interpolated(AppDb db, string id)
    {
        await db.Database.ExecuteSqlRawAsync($"DELETE FROM Items WHERE Id = {id}");
    }
}

# Team-owned Azure alert rules

This folder is the team's. **Harness upgrades never touch it**: `harness/azure/setup.sh` never reads,
deploys, upgrades or deletes anything here, and no harness workflow uses it. Put your own Azure
alert rule templates here, next to the harness's starter rules in the same resource group.

## How to add your own rule

1. Copy `harness/azure/estate/team-rule.example.bicep` here as `<what>.bicep` (for example
   `nsg-rule-changed.bicep`). Change the query, `what`, `level` (`call` rings and texts, `text` sends an SMS,
   `notify` sends an e-mail or Teams message; the levels of `harness/config/alert-routes.yml`) and the description: write the owner and the first response step in it.
2. Check it builds: `az bicep build -f team-azure-alerts/<what>.bicep`.
3. Deploy it into the harness's resource group with your own deployment name (never `harness-*`):

   ```sh
   az deployment group create --subscription <sub> -g <resource group> -n team-alerts \
     -f team-azure-alerts/<what>.bicep \
     -p workspaceName=<workspace> installStem=<stem> \
        pageActionGroupName=<AG_PAGE_NAME> pageTextActionGroupName=<AG_PAGE_TEXT_NAME> \
        notifyActionGroupName=<AG_NOTIFY_NAME> level=notify
   ```

   The values are in `harness/azure/setup.env`. The rule uses the harness's action groups by name, so
   it pages the same on-call rotation (one paging path).
4. Tell the on-call person first: writing an alert rule pages them once (the harness's
   monitoring-changed rule).

Name rules `alert-<stem>-team-<what>`. **Tag them**: the Azure and Entra dashboard lists the fired
alerts of rules tagged `workload=security-harness` and `harness-part=estate` (through Resource Graph),
so an untagged rule pages but never shows there. The example's default `tags` already carry both.
With `harness-part=estate` the rule also shows in `harness/azure/setup.sh status` and is removed by
`setup.sh teardown all`. To keep it out of every harness command, drop `harness-install` and keep
your own tag (for example `owner=<team>`) next to `workload` and `harness-part`, or accept that it
does not appear on the dashboard.

The harness's own starter rules are in `harness/azure/estate/` (see its README.md, "Adding your own
rule"). Edit those in the portal as you like; to reset one, run
`harness/azure/setup.sh estate-alerts --rule NAME`.

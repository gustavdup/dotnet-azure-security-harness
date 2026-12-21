# Team-owned Azure alert rules

This folder is the team's. **Harness upgrades never touch it**: `harness/azure/setup.sh` never reads,
deploys, upgrades or deletes anything here, and no harness workflow uses it. Put your own Azure
alert rule templates here, next to the harness's starter rules in the same resource group.

## How to add your own rule

1. Copy `harness/azure/estate/team-rule.example.bicep` here as `<what>.bicep` (for example
   `nsg-rule-changed.bicep`). Change the query, `what`, `page` (true wakes someone up, false sends an
   e-mail or Teams message) and the description: write the owner and the first response step in it.
2. Check it builds: `az bicep build -f team-azure-alerts/<what>.bicep`.
3. Deploy it into the harness's resource group with your own deployment name (never `harness-*`):

   ```sh
   az deployment group create --subscription <sub> -g <resource group> -n team-alerts \
     -f team-azure-alerts/<what>.bicep \
     -p workspaceName=<workspace> installStem=<stem> \
        pageActionGroupName=<AG_PAGE_NAME> notifyActionGroupName=<AG_NOTIFY_NAME>
   ```

   The values are in `harness/azure/setup.env`. The rule uses the harness's action groups by name, so
   it pages the same on-call rotation (one paging path).
4. Tell the on-call person first: writing an alert rule pages them once (the harness's
   monitoring-changed rule).

Name rules `alert-<stem>-team-<what>`: the Azure and Entra dashboard lists every `alert-<stem>-*`
alert. Tags are your choice: with `harness-part=estate` the rule shows in `harness/azure/setup.sh status`
and is removed by `setup.sh teardown all`; without the harness tags nothing in the harness touches it.

The harness's own starter rules are in `harness/azure/estate/` (see its README.md, "Adding your own
rule"). Edit those in the portal as you like; to reset one, run
`harness/azure/setup.sh estate-alerts --rule NAME`.

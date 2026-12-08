# Microsoft Sentinel Logic Apps Playbooks

Ready-to-deploy Azure Resource Manager (ARM) templates designed for **System-Assigned Managed Identity** authentication, removing stored client secrets and simplifying least-privilege RBAC setup.

## Playbook Inventory

| ID | Template | Trigger | Action Summary | Required Entra / Sentinel RBAC |
| :--- | :--- | :--- | :--- | :--- |
| `PB-01` | [PB-01_Revoke_Entra_Sessions_Disable_User.json](PB-01_Revoke_Entra_Sessions_Disable_User.json) | Sentinel Incident | Revokes Entra refresh tokens (`revokeSignInSessions`), disables account on `Critical` alerts, and documents action on incident | `Microsoft Sentinel Responder`, Graph `User.ReadWrite.All` |
| `PB-02` | [PB-02_Enrich_Incident_IP_Risk_And_Comments.json](PB-02_Enrich_Incident_IP_Risk_And_Comments.json) | Sentinel Incident | Extracts IP/Account entities, appends Entra RiskyUser context, and writes structured triage checklist comment | `Microsoft Sentinel Contributor`, Graph `IdentityRiskyUser.Read.All` |
| `PB-03` | [PB-03_Isolate_Compromised_App_Remove_OAuth_Grant.json](PB-03_Isolate_Compromised_App_Remove_OAuth_Grant.json) | Sentinel Incident | Revokes flagged `oauth2PermissionGrants` and disables suspicious Service Principal sign-in | `Microsoft Sentinel Responder`, Graph `DelegatedPermissionGrant.ReadWrite.All`, `Application.ReadWrite.All` |
| `PB-04` | [PB-04_Create_LOPDP_72h_Triage_Snapshot.json](PB-04_Create_LOPDP_72h_Triage_Snapshot.json) | Sentinel Incident | Tags `High`/`Critical` data-exposure incidents with LOPDP Art. 43 72-hour breach assessment SLA metadata | `Microsoft Sentinel Responder` |

## Deployment Notes

1. Deploy via Azure CLI inside an authorized lab subscription:
   ```bash
   az deployment group create \
     --resource-group rg-sentinel-lab \
     --template-file playbooks/logic-apps/PB-01_Revoke_Entra_Sessions_Disable_User.json
   ```
2. Authorize the `azuresentinel` API connection and assign only the scoped Microsoft Graph application permissions required by the selected playbook to its Managed Identity.
3. Keep `PB-01` and `PB-03` on manual SOC analyst trigger during initial pilot tuning before attaching them to automated Sentinel Analytics Rules.

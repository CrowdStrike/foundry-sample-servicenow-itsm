## ServiceNow ITSM and SIR Foundry App

The ServiceNow ITSM and SIR App is a Foundry application that facilitates integration between CrowdStrike and ServiceNow ITSM systems. It provides functionality for creating and managing incidents in ServiceNow, tracking entity mappings between systems, and implementing throttling mechanisms to control workflow execution.

## Key Capabilities
- **One-Way Alert Synchronization**: Provides building blocks to automatically create/update ServiceNow incidents from CrowdStrike alerts
- **Entity Mapping**: Tracks relationships between CrowdStrike entities and ServiceNow tickets
- **Multiple Ticket Type Support**: Creates standard incidents or Security Incident Response (SIR) tickets
- **Ticket as Container**: Associates multiple security objects with a single ServiceNow ticket
- **Time-Based Throttling**: Controls update flow to prevent duplicate tickets
- **Customizable Fields**: Maps CrowdStrike data to ServiceNow fields with support for custom fields

## Prerequisites
- **Falcon Foundry, Falcon Insight, Falcon Next-Gen SIEM, or Charlotte Agentic SOAR.** Any one of these [lets you install Falcon Foundry apps](https://docs.crowdstrike.com/access?ft:originId=y3b1305d). The base [execution entitlement tier](https://docs.crowdstrike.com/access?ft:originId=oe5fed33) includes 10,000 action executions a month.
- **ServiceNow instance with ITSM.** For Security Incident Response (SIR) tickets, you also need the ServiceNow Security Incident Response module. Falcon must be able to reach the instance over HTTPS.
- **ServiceNow credentials.** At install time you enter the instance URL and the credentials for one of the authentication methods below. The service account needs read and write access to `incident` (and `sn_si_incident` for SIR), and read access to `sys_user_group` and `sys_choice`.
- **Scopes.** The app asks for `api-integrations:read` and `api-integrations:write` to call ServiceNow through its API integration, `custom-storage:read` and `custom-storage:write` to store entity mappings and throttling state in its collections, and `workflow:read` and `workflow:write` for the workflow actions it adds to Falcon Fusion.
- **Roles.** Installing needs App User, App Developer, or Falcon Administrator. The app defines no roles of its own, so anyone in your CID can use its actions once it's installed.

## Authentication Support
- Basic Authentication
- OAuth 2.0 Client Credentials grant
- OAuth 2.0 JWT Bearer grant

For Basic Authentication, use a dedicated ServiceNow service account with **Web service access only** checked, because recent ServiceNow releases block Basic Authentication API calls from users who can log in to the UI, such as `admin`. The account also needs to read `sys_choice`, which Falcon uses to test the connection during installation. If either is missing, installation fails with "(403). The provided configuration is invalid." See [ServiceNow Service Account Setup](https://github.com/CrowdStrike/foundry-sample-servicenow-itsm/blob/main/USERDOCS.md#servicenow-service-account-setup) for the required roles and ACLs.

## Documentation
- The source code for this app can be found on GitHub: [https://github.com/CrowdStrike/foundry-sample-servicenow-itsm](https://github.com/CrowdStrike/foundry-sample-servicenow-itsm)
- Detailed component overview: [https://github.com/CrowdStrike/foundry-sample-servicenow-itsm/blob/main/COMPONENTS.md](https://github.com/CrowdStrike/foundry-sample-servicenow-itsm/blob/main/COMPONENTS.md)
- Use-cases & advanced features: [https://github.com/CrowdStrike/foundry-sample-servicenow-itsm/blob/main/USERDOCS.md](https://github.com/CrowdStrike/foundry-sample-servicenow-itsm/blob/main/USERDOCS.md)

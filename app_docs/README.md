## ServiceNow ITSM and SIR Foundry App

The ServiceNow ITSM and SIR App is a Foundry application that facilitates integration between CrowdStrike and ServiceNow ITSM systems. It provides functionality for creating and managing incidents in ServiceNow, tracking entity mappings between systems, and implementing throttling mechanisms to control workflow execution.

## Key Capabilities
- **One-Way Alert Synchronization**: Provides building blocks to automatically create/update ServiceNow incidents from CrowdStrike alerts
- **Entity Mapping**: Tracks relationships between CrowdStrike entities and ServiceNow tickets
- **Multiple Ticket Type Support**: Creates standard incidents or Security Incident Response (SIR) tickets
- **Ticket as Container**: Associates multiple security objects with a single ServiceNow ticket
- **Time-Based Throttling**: Controls update flow to prevent duplicate tickets
- **Customizable Fields**: Maps CrowdStrike data to ServiceNow fields with support for custom fields

## Authentication Support
- Basic Authentication
- OAuth 2.0 Client Credentials grant
- OAuth 2.0 JWT Bearer grant

For Basic Authentication, use a dedicated ServiceNow service account with **Web service access only** checked, because recent ServiceNow releases block Basic Authentication API calls from users who can log in to the UI, such as `admin`. The account also needs to read `sys_choice`, which Falcon uses to test the connection during installation. If either is missing, installation fails with "(403). The provided configuration is invalid." See [ServiceNow Service Account Setup](https://github.com/CrowdStrike/foundry-sample-servicenow-itsm/blob/main/USERDOCS.md#servicenow-service-account-setup) for the required roles and ACLs.

## Documentation
- The source code for this app can be found on GitHub: [https://github.com/CrowdStrike/foundry-sample-servicenow-itsm](https://github.com/CrowdStrike/foundry-sample-servicenow-itsm)
- Detailed component overview: [https://github.com/CrowdStrike/foundry-sample-servicenow-itsm/blob/main/COMPONENTS.md](https://github.com/CrowdStrike/foundry-sample-servicenow-itsm/blob/main/COMPONENTS.md)
- Use-cases & advanced features: [https://github.com/CrowdStrike/foundry-sample-servicenow-itsm/blob/main/USERDOCS.md](https://github.com/CrowdStrike/foundry-sample-servicenow-itsm/blob/main/USERDOCS.md)

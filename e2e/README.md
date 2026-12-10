# E2E Tests

End-to-end tests for the ServiceNow ITSM Foundry app using Playwright.

## Tests Included

- **Workflow Action Verification**: Verifies that the app's five ITSM Helper actions are available in the Falcon Fusion workflow builder

## About This App

This app adds workflow actions for creating and managing ServiceNow ITSM and Security Incident Response (SIR) incidents, tracking mappings between Falcon and ServiceNow entities, and throttling workflow runs. It ships no workflows of its own, so you use its actions in workflows you build. The E2E tests verify that each action is installed and opens in the workflow builder.

## Setup

```bash
npm ci
npx playwright install chromium
cp .env.sample .env
# Edit .env with your credentials
```

## Run Tests

```bash
npm test              # All tests
npm run test:debug    # Debug mode
npm run test:ui       # Interactive UI
```

## Environment Variables

```env
# CrowdStrike Falcon Configuration
APP_NAME=foundry-sample-servicenow-itsm
FALCON_BASE_URL=https://falcon.us-2.crowdstrike.com
FALCON_USERNAME=your-username
FALCON_PASSWORD=your-password
FALCON_AUTH_SECRET=your-mfa-secret

# ServiceNow Instance Configuration (Required for App Installation)
SERVICENOW_INSTANCE_URL=https://dev123456.service-now.com
SERVICENOW_USERNAME=your-servicenow-username
SERVICENOW_PASSWORD=your-servicenow-password
```

**Important:**
- The `APP_NAME` must exactly match the app name as deployed in Falcon.
- ServiceNow credentials are required for app installation as the app needs to configure API integration with a ServiceNow instance.
- You'll need a valid ServiceNow developer instance. Get one free at [developer.servicenow.com](https://developer.servicenow.com).

## Test Flow

1. **Setup**: Authenticates and installs the app
2. **Workflow Action Verification**:
   - Creates an on-demand workflow in the Falcon Fusion workflow builder
   - Searches for each ITSM Helper action (Check if external entity exists, Establish mapping, Create Incident, Create SIR Incident, Throttle)
   - Verifies that each action's details panel opens
3. **Teardown**: Uninstalls the app

## CI/CD

Tests run automatically in GitHub Actions on push/PR to main. The workflow deploys the app, runs tests, and cleans up.

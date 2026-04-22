# Morpheus CyberArk PAM Plugin

A Morpheus plugin for integrating with **CyberArk Privileged Access Manager (PAM) Self-Hosted** via the PVWA REST API. This plugin enables Morpheus to retrieve and store credentials externally in CyberArk, keeping secret values out of the Morpheus database.

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                        Morpheus                                   │
│                                                                   │
│  ┌──────────────────────┐   ┌──────────────────────────────────┐ │
│  │  Cypher Mount Point  │   │  Trust Integration               │ │
│  │  cyberarkpam/        │   │  Infrastructure > Trust >        │ │
│  │                      │   │  Integrations > CyberArk PAM     │ │
│  │  cyberarkpam/        │   │                                  │ │
│  │  <SafeName>/         │   │  • Account discovery (metadata)  │ │
│  │  <AccountId>         │   │  • Credential store (ref only)   │ │
│  └──────────┬───────────┘   └──────────────┬───────────────────┘ │
│             │                              │                      │
│             └──────────┬───────────────────┘                      │
│                        │                                          │
│              ┌─────────▼──────────┐                              │
│              │  CyberArkPAMAPI    │  (HTTP client layer)         │
│              └─────────┬──────────┘                              │
└────────────────────────┼────────────────────────────────────────┘
                         │  HTTPS / PVWA REST API
                         ▼
┌─────────────────────────────────────────────────────────────────┐
│                   CyberArk PAM                                    │
│                                                                   │
│  PVWA  ──►  Vault  ──►  Safes  ──►  Accounts (Secrets)          │
│  (REST API gateway)                                               │
│                                                                   │
│  Auth:  POST /PasswordVault/API/auth/{type}/Logon                │
│  List:  GET  /PasswordVault/API/Accounts                         │
│  Get:   GET  /PasswordVault/API/Accounts/{id}/Password/Retrieve  │
│  Add:   POST /PasswordVault/API/Accounts                         │
│  Upd:   POST /PasswordVault/API/Accounts/{id}/Password/Update    │
└─────────────────────────────────────────────────────────────────┘
```

### Key Concepts

**CyberArk PAM vs Conjur:**  
This plugin integrates with **CyberArk PAM Self-Hosted** (formerly PAS/EPV), the enterprise PAM product used for managing privileged accounts on infrastructure. This is different from **CyberArk Conjur**, which is the DevOps/machine-identity secrets manager. PAM uses the PVWA REST API; Conjur uses its own separate API.

**Safes:**  
Safes are the access-controlled containers in the CyberArk Vault. Accounts (secrets) live inside Safes. The service account used for the integration in Morpheus must have `List Accounts` and `Retrieve Accounts` permissions on the Safes you want to use.

**Accounts:**  
An Account in CyberArk PAM is a credential object — it has a username, address (target system), platform ID (policy template), and the secret value (password or SSH key). Morpheus references accounts by their CyberArk Account ID.

---

## Plugin Structure

```
src/main/groovy/com/morpheusdata/cyberarkpam/
├── CyberArkPAMPlugin.groovy          # Plugin entry point — registers providers
├── CyberArkPAMAPI.groovy             # PVWA REST API client (all HTTP logic)
├── CyberArkPAMCypherProvider.groovy  # Cypher mount point: cyberarkpam/
└── CyberArkPAMCredentialProvider.groovy  # Trust Integration / credential store
```

---

## Building

Requires Java 11 and Gradle.

```bash
./gradlew shadowJar
```

The plugin JAR will be produced at `build/libs/morpheus-cyberark-pam-plugin-1.0.0.jar`.

Upload via: **Administration > Integrations > Plugins > Upload Plugin**

---

## Configuration

### Step 1: Plugin-level settings (optional, for Cypher)

After uploading, go to **Administration > Integrations > Plugins > CyberArk PAM > Settings** and configure the default PVWA connection. This is used by the Cypher mount point when no specific integration is referenced.

### Step 2: Trust Integration (for credential store)

Go to **Infrastructure > Trust > Integrations > + Add > CyberArk PAM**

| Field | Required | Description |
|-------|----------|-------------|
| Name | Yes | Friendly name (e.g. "CyberArk PAM - Production") |
| PVWA URL | Yes | Base URL: `https://pvwa.company.com` |
| Auth Type | Yes | `CyberArk` (local) or `LDAP` (Active Directory) |
| Username | Yes | Service account with vault access |
| Password | Yes | Service account password |
| Safes to Sync | No | Comma-separated Safe names. Leave blank = all accessible Safes |
| Account Filter | No | Search string to filter accounts (name, username, address) |
| Verify SSL | Yes | Disable only for self-signed cert lab environments |

On **Save**, the plugin will test connectivity to the PVWA and report success/failure inline.

---

## Usage

### Cypher (automation / scripts)

Reference secrets in Tasks, Workflows, and Templates:

```bash
# Retrieve a secret by Safe name + Account Name (preferred)
<%=cypher.read('cyberarkpam/InfrastructureSafe/WindowsAdmin_Prod')%>

# Retrieve a secret by Safe name + Account ID (also supported)
<%=cypher.read('cyberarkpam/InfrastructureSafe/12_3456789')%>

# Use in a shell script task
DB_PASSWORD=<%=cypher.read('cyberarkpam/DatabaseSafe/OracleApp_Prod')%>
```

The Cypher key format is: `cyberarkpam/<SafeName>/<AccountId>`

The Account ID can be found in the PVWA UI or via the account discovery sync.

### Credential Store (provisioning / cloud integrations)

1. When configuring a cloud, provisioning spec, or other integration that accepts credentials, select **CyberArk PAM** as the credential type.
2. Choose from the discovered accounts (populated during sync).
3. The actual password is retrieved from CyberArk at use time — never stored in Morpheus.

---

## Service Account Permissions Required in CyberArk

The Morpheus service account needs the following Safe Member permissions on each Safe to sync:

| Permission | Required For |
|------------|-------------|
| List Accounts | Account discovery / sync |
| Retrieve Accounts | Secret retrieval (Cypher, credential use) |
| Add Accounts | `storeCredential` (onboarding new accounts) |
| Update Credential Properties | Password updates via Cypher write |

**Note:** The service account does NOT need "View Safe Members", "Manage Safe", or any PSM/session permissions for this integration.
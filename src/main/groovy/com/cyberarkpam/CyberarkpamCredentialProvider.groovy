package com.cyberarkpam

import com.morpheusdata.core.MorpheusContext
import com.morpheusdata.core.Plugin
import com.morpheusdata.core.providers.CredentialProvider
import com.morpheusdata.model.AccountCredential
import com.morpheusdata.model.AccountIntegration
import com.morpheusdata.model.Icon
import com.morpheusdata.model.OptionType
import com.morpheusdata.response.ServiceResponse
import groovy.util.logging.Slf4j

/**
 * CyberArkPAMCredentialProvider
 *
 * Implements com.morpheusdata.core.providers.CredentialProvider (morpheus-plugin-api 1.2.13).
 *
 * Abstract methods required by the interface (derived from compiler errors + PluginCredentialService.groovy):
 *   MorpheusContext getMorpheus()
 *   Icon           getIcon()
 *   List           getIntegrationOptionTypes()
 *   ServiceResponse verify(AccountIntegration, Map)
 *   ServiceResponse refresh(AccountIntegration)           ← called by refreshAccountIntegration()
 *   ServiceResponse loadCredentialData(AccountIntegration, AccountCredential, Map)
 *   ServiceResponse createCredential(AccountIntegration, AccountCredential, Map)
 *   ServiceResponse updateCredential(AccountIntegration, AccountCredential, Map)
 *   ServiceResponse deleteCredential(AccountIntegration, AccountCredential, Map)
 */
@Slf4j
class CyberArkPAMCredentialProvider implements CredentialProvider {

    Plugin plugin
    MorpheusContext morpheusContext

    CyberArkPAMCredentialProvider(Plugin plugin, MorpheusContext morpheusContext) {
        this.plugin = plugin
        this.morpheusContext = morpheusContext
    }

    // -------------------------------------------------------------------------
    // PluginProvider base — identity
    // -------------------------------------------------------------------------

    @Override
    String getCode() {
        return 'cyberark-pam-credential-provider'
    }

    @Override
    String getName() {
        return 'CyberArk PAM'
    }

    @Override
    MorpheusContext getMorpheus() {
        return morpheusContext
    }

    @Override
    Plugin getPlugin() {
        return plugin
    }

    @Override
    Icon getIcon() {
        // Return null — no custom icon bundled yet.
        // To add one: place SVG in src/main/resources/assets/ and return:
        //   new Icon(path:'assets/cyberark.svg', darkPath:'assets/cyberark-dark.svg')
        return null
    }

    // -------------------------------------------------------------------------
    // Integration form fields
    // Returned as getIntegrationOptionTypes() — shown on the Add Integration form
    // -------------------------------------------------------------------------

    @Override
    List<OptionType> getIntegrationOptionTypes() {
        return [
            new OptionType(
                name        : 'PVWA URL',
                code        : 'cyberarkPamPvwaUrl',
                fieldName   : 'serviceUrl',
                fieldContext: 'domain',
                fieldLabel  : 'PVWA URL',
                displayOrder: 10,
                required    : true,
                inputType   : OptionType.InputType.TEXT,
                placeHolder : 'https://pvwa.company.com',
                helpText    : 'Base URL of the CyberArk PVWA server. No trailing slash needed.'
            ),
            new OptionType(
                name        : 'Auth Type',
                code        : 'cyberarkPamAuthType',
                fieldName   : 'authType',
                fieldContext: 'config',
                fieldLabel  : 'Auth Type',
                displayOrder: 20,
                required    : true,
                inputType   : OptionType.InputType.TEXT,
                defaultValue: 'CyberArk',
                helpText    : 'Authentication type: "CyberArk" for local vault users, "LDAP" for Active Directory.'
            ),
            new OptionType(
                name        : 'Username',
                code        : 'cyberarkPamUsername',
                fieldName   : 'serviceUsername',
                fieldContext: 'domain',
                fieldLabel  : 'Username',
                displayOrder: 30,
                required    : true,
                inputType   : OptionType.InputType.TEXT,
                helpText    : 'Service account with List/Retrieve Accounts permissions on the target Safes.'
            ),
            new OptionType(
                name        : 'Password',
                code        : 'cyberarkPamPassword',
                fieldName   : 'servicePassword',
                fieldContext: 'domain',
                fieldLabel  : 'Password',
                displayOrder: 40,
                required    : true,
                inputType   : OptionType.InputType.PASSWORD,
                helpText    : 'Password for the CyberArk service account.'
            ),
            new OptionType(
                name        : 'Safes to Sync',
                code        : 'cyberarkPamSafes',
                fieldName   : 'safes',
                fieldContext: 'config',
                fieldLabel  : 'Safes to Sync',
                displayOrder: 50,
                required    : false,
                inputType   : OptionType.InputType.TEXT,
                placeHolder : 'InfraSafe, LinuxSafe',
                helpText    : 'Comma-separated Safe names. Leave blank to discover all accessible Safes.'
            ),
            new OptionType(
                name        : 'Ignore SSL',
                code        : 'cyberarkPamIgnoreSsl',
                fieldName   : 'ignoreSSL',
                fieldContext: 'config',
                fieldLabel  : 'Ignore SSL',
                displayOrder: 60,
                required    : false,
                inputType   : OptionType.InputType.CHECKBOX,
                defaultValue: 'off',
                helpText    : 'Disable SSL verification for lab environments with self-signed certificates.'
            )
        ]
    }

    // -------------------------------------------------------------------------
    // verify() — called by validateIntegrationConfiguration() on Save
    // -------------------------------------------------------------------------

    @Override
    ServiceResponse verify(AccountIntegration integration, Map opts) {
        log.info("CyberArk PAM: verifying connectivity for integration '${integration.name}'")
        try {
            Map config = extractConfig(integration)
            log.debug("CyberArk PAM: verify extracted config for '${integration.name}' -> " +
                "pvwaUrl='${config.pvwaUrl}', authType='${config.authType}', username='${config.username}', " +
                "verifySsl=${config.verifySsl}, safes='${config.safes}', passwordSet=${(config.password ? true : false)}")
            Map result = CyberArkPAMAPI.testConnection(
                config.pvwaUrl, config.authType, config.username, config.password, config.verifySsl
            )
            return result.success ?
                ServiceResponse.success(result.message) :
                ServiceResponse.error(result.message as String)
        } catch (Exception e) {
            log.error("CyberArk PAM verify error: ${e.message}", e)
            return ServiceResponse.error("Connectivity check failed: ${e.message}")
        }
    }

    // -------------------------------------------------------------------------
    // refresh() — called by refreshAccountIntegration() during sync
    // -------------------------------------------------------------------------

    @Override
    void refresh(AccountIntegration integration) {
        log.info("CyberArk PAM: syncing accounts for integration '${integration.name}'")
        try {
            Map config = extractConfig(integration)
            List<Map> accounts = CyberArkPAMAPI.listAccounts(
                config.pvwaUrl, config.authType, config.username, config.password,
                config.verifySsl, config.safes, ''
            )
            log.info("CyberArk PAM: discovered ${accounts.size()} accounts for '${integration.name}'")
            accounts.each { acct ->
                log.debug("  Account: ${acct.name} | ID: ${acct.id} | Safe: ${acct.safeName} | ${acct.userName}@${acct.address}")
            }
            log.info("CyberArk PAM: sync complete — ${accounts.size()} accounts discovered")
        } catch (Exception e) {
            log.error("CyberArk PAM refresh failed for '${integration.name}': ${e.message}", e)
            log.error("CyberArk PAM: sync error (integration will show failed state)")
        }
    }

    // -------------------------------------------------------------------------
    // loadCredentialData() — fetches the secret value for a credential on demand
    // Called before provisioning/cloud auth to populate credential.data
    // -------------------------------------------------------------------------

    @Override
    ServiceResponse loadCredentialData(AccountIntegration integration, AccountCredential credential, Map opts) {
        log.debug("CyberArk PAM: loadCredentialData for credential '${credential.name}'")
        try {
            Map config = extractConfig(integration)
            String accountId = credential.externalId
            if (!accountId) {
                return ServiceResponse.error('Missing externalId on credential — re-sync the integration')
            }
            String secretValue = CyberArkPAMAPI.retrieveSecret(
                config.pvwaUrl, config.authType, config.username, config.password, config.verifySsl, accountId
            )
            if (secretValue == null) {
                return ServiceResponse.error("No secret returned for accountId=${accountId} — check PVWA permissions")
            }
            // Return the secret in a data map — Morpheus maps this via the credential type's optionTypes
            return ServiceResponse.success([password: secretValue])
        } catch (Exception e) {
            log.error("CyberArk PAM loadCredentialData failed for '${credential?.name}': ${e.message}", e)
            return ServiceResponse.error("Secret retrieval failed: ${e.message}")
        }
    }

    // -------------------------------------------------------------------------
    // createCredential() — onboards a new account into CyberArk PAM from Morpheus
    // -------------------------------------------------------------------------

    @Override
    ServiceResponse createCredential(AccountIntegration integration, AccountCredential credential, Map opts) {
        log.debug("CyberArk PAM: createCredential '${credential.name}'")
        try {
            Map config = extractConfig(integration)
            // Safe name comes from opts, or fall back to first configured Safe
            String safeName = opts?.safeName as String
            if (!safeName && config.safes) {
                safeName = CyberArkPAMAPI.parseSafeList(config.safes as String)?.first()
            }
            if (!safeName) {
                return ServiceResponse.error('Safe name required. Provide opts.safeName or configure "Safes to Sync".')
            }
            String platformId = (opts?.platformId ?: 'WinServerLocal') as String
            // credential.data is pre-populated by Morpheus via the credential type optionTypes
            String username = credential.data?.username ?: credential.username ?: credential.name
            String password = credential.data?.password ?: credential.password

            Map result = CyberArkPAMAPI.addAccount(
                config.pvwaUrl, config.authType, config.username, config.password, config.verifySsl,
                safeName, platformId, credential.name, credential.name, username, password
            )
            if (result.success) {
                credential.externalId = result.accountId as String
                return ServiceResponse.success(credential)
            } else {
                return ServiceResponse.error(result.message as String)
            }
        } catch (Exception e) {
            log.error("CyberArk PAM createCredential failed: ${e.message}", e)
            return ServiceResponse.error("Failed to onboard credential: ${e.message}")
        }
    }

    // -------------------------------------------------------------------------
    // updateCredential() — updates the stored password for an existing account
    // -------------------------------------------------------------------------

    @Override
    ServiceResponse updateCredential(AccountIntegration integration, AccountCredential credential, Map opts) {
        log.debug("CyberArk PAM: updateCredential '${credential.name}' (externalId=${credential.externalId})")
        try {
            Map config = extractConfig(integration)
            String accountId = credential.externalId
            if (!accountId) {
                return ServiceResponse.error('Missing externalId — cannot update credential without CyberArk Account ID')
            }
            String newPassword = credential.data?.password ?: credential.password
            if (!newPassword) {
                return ServiceResponse.error('No password value provided for update')
            }
            Map result = CyberArkPAMAPI.updateAccountPassword(
                config.pvwaUrl, config.authType, config.username, config.password, config.verifySsl,
                accountId, newPassword
            )
            return result.success ? ServiceResponse.success(credential) : ServiceResponse.error(result.message as String)
        } catch (Exception e) {
            log.error("CyberArk PAM updateCredential failed: ${e.message}", e)
            return ServiceResponse.error("Update failed: ${e.message}")
        }
    }

    // -------------------------------------------------------------------------
    // deleteCredential() — CyberArk accounts are never deleted via Morpheus
    // We remove the Morpheus reference only; the account stays in CyberArk
    // -------------------------------------------------------------------------

    @Override
    ServiceResponse deleteCredential(AccountIntegration integration, AccountCredential credential, Map opts) {
        log.warn("CyberArk PAM: deleteCredential requested for '${credential.name}' " +
                 "(externalId=${credential.externalId}) — Morpheus reference removed, CyberArk account unchanged")
        return ServiceResponse.success(credential)
    }

    // -------------------------------------------------------------------------
    // Private helpers

    /** Treats true, 'true', 'on', '1', 'yes' as truthy — handles configMap checkbox variations. */
    private static boolean isTruthy(Object val) {
        if (val == null) return false
        if (val instanceof Boolean) return val
        return val.toString().toLowerCase() in ['true', 'on', '1', 'yes']
    }

    // -------------------------------------------------------------------------

    /**
     * Extract PVWA connection config from the AccountIntegration model.
     * Field mapping (standard AccountIntegration fields used):
     *   serviceUrl      → PVWA URL
     *   serviceUsername → username
     *   servicePassword → password
     *   servicePath     → authType (CyberArk / LDAP)
     *   serviceToken    → safes (comma-separated Safe names)
     *   serviceFlag     → ignoreSsl checkbox (on = ignore SSL)
     */
    private Map extractConfig(AccountIntegration integration) {
        return [
            pvwaUrl  : integration.serviceUrl as String,
            authType : (integration.configMap?.authType ?: 'CyberArk') as String,
            username : integration.serviceUsername as String,
            password : integration.servicePassword as String,
            verifySsl: !isTruthy(integration.configMap?.ignoreSSL),
            safes    : (integration.configMap?.safes ?: '') as String
        ]
    }
}
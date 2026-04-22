package com.cyberarkpam

import com.morpheusdata.cypher.Cypher
import com.morpheusdata.cypher.CypherModule
import com.morpheusdata.cypher.CypherObject
import groovy.util.logging.Slf4j

/**
 * CyberArkPAMCypherModule
 *
 * Implements CypherModule using the cypher-core 0.5.1 API (same as generator scaffold).
 *
 * Cypher key formats:
 *   cyberarkpam/<SafeName>/<AccountId>
 *   cyberarkpam/<SafeName>/<AccountName>
 *
 * Read  → retrieves the account password from CyberArk PVWA
 * Write → updates the stored password for an existing onboarded account
 * Delete → no-op (CyberArk accounts are never removed via Morpheus)
 */
@Slf4j
class CyberArkPAMCypherModule implements CypherModule {

    Cypher cypher
    Map pluginConfig

    CyberArkPAMCypherModule(Map pluginConfig) {
        this.pluginConfig = pluginConfig
    }

    @Override
    void setCypher(Cypher cypher) {
        this.cypher = cypher
    }

    /**
     * Retrieve a password from CyberArk PAM.
     *
     * @param relativeKey  path after the mount point, e.g. "InfrastructureSafe/12_3456789"
     * @param path         full cypher path, e.g. "cyberarkpam/InfrastructureSafe/12_3456789"
     * @param leaseTimeout lease TTL in ms (ignored — secret is always fetched live from PVWA)
     */
    @Override
    CypherObject read(String relativeKey, String path, Long leaseTimeout, String leaseObjectRef, String createdBy) {
        try {
            if (!pluginConfig) {
                log.error('CyberArk PAM Cypher: plugin config not available')
                return null
            }

            Map parsed = parseSafeAndToken(relativeKey)
            if (!parsed) {
                log.error("CyberArk PAM Cypher: invalid path '${relativeKey}'. Expected: <SafeName>/<AccountId|AccountName>")
                return null
            }

            String safeName = parsed.safeName as String
            String accountToken = parsed.accountToken as String

            log.debug("CyberArk PAM Cypher read: relativeKey=${relativeKey}, safeName=${safeName}, token=${accountToken}")

            List<Map> candidates = CyberArkPAMAPI.listAccounts(
                pluginConfig.pvwaUrl as String,
                pluginConfig.authType as String,
                pluginConfig.username as String,
                pluginConfig.password as String,
                pluginConfig.verifySsl != false,
                safeName,
                accountToken
            ) ?: []

            String accountId = resolveAccountId(candidates, accountToken)
            if (!accountId) {
                log.warn("CyberArk PAM Cypher: unable to resolve token='${accountToken}' in safe='${safeName}'. " +
                    "Candidates returned=${candidates.size()}. Use <Safe>/<AccountId> or ensure Account Name is unique.")
                return null
            }

            String secretValue = CyberArkPAMAPI.retrieveSecret(
                pluginConfig.pvwaUrl as String,
                pluginConfig.authType as String,
                pluginConfig.username as String,
                pluginConfig.password as String,
                pluginConfig.verifySsl != false,
                accountId
            )

            if (secretValue == null) {
                log.warn("CyberArk PAM Cypher: no secret returned for accountId=${accountId} — check PVWA permissions")
                return null
            }

            return new CypherObject(path, secretValue, leaseTimeout, leaseObjectRef, createdBy)

        } catch (Exception e) {
            log.error("CyberArk PAM Cypher read failed for '${relativeKey}': ${e.message}", e)
            return null
        }
    }

    /**
     * Update a password in CyberArk PAM.
     * The account must already be onboarded — this updates its stored credential.
     */
    @Override
    CypherObject write(String relativeKey, String path, String value, Long leaseTimeout, String leaseObjectRef, String createdBy) {
        try {
            if (!pluginConfig) {
                log.error('CyberArk PAM Cypher: plugin config not available')
                return null
            }

            String accountId = extractAccountId(relativeKey)
            if (!accountId) {
                log.error("CyberArk PAM Cypher: invalid path '${relativeKey}' for write")
                return null
            }

            log.debug("CyberArk PAM Cypher write: relativeKey=${relativeKey}, accountId=${accountId}")

            Map result = CyberArkPAMAPI.updateAccountPassword(
                pluginConfig.pvwaUrl as String,
                pluginConfig.authType as String,
                pluginConfig.username as String,
                pluginConfig.password as String,
                pluginConfig.verifySsl != false,
                accountId,
                value
            )

            if (!result.success) {
                log.error("CyberArk PAM Cypher write failed for accountId=${accountId}: ${result.message}")
                return null
            }

            return new CypherObject(path, value, leaseTimeout, leaseObjectRef, createdBy)

        } catch (Exception e) {
            log.error("CyberArk PAM Cypher write failed for '${relativeKey}': ${e.message}", e)
            return null
        }
    }

    /**
     * Delete is not supported — CyberArk PAM accounts should never be removed via Morpheus.
     * Returns true so Morpheus removes its Cypher key reference without treating it as an error.
     */
    @Override
    boolean delete(String relativeKey, String path, CypherObject object) {
        log.warn("CyberArk PAM Cypher: delete requested for '${relativeKey}' — " +
                 "Morpheus Cypher reference removed but CyberArk account is unchanged")
        return true
    }

    @Override
    String getUsage() {
        return 'Retrieve secrets from CyberArk PAM. Key formats: cyberarkpam/<SafeName>/<AccountId> or cyberarkpam/<SafeName>/<AccountName>'
    }

    @Override
    String getHTMLUsage() {
        return '<p>Retrieve secrets from CyberArk PAM.</p>' +
               '<p>Key formats:</p>' +
               '<ul>' +
               '<li><code>cyberarkpam/&lt;SafeName&gt;/&lt;AccountId&gt;</code></li>' +
               '<li><code>cyberarkpam/&lt;SafeName&gt;/&lt;AccountName&gt;</code></li>' +
               '</ul>' +
               '<p>Examples:</p>' +
               '<ul>' +
               '<li><code>cyberarkpam/InfrastructureSafe/12_3456789</code></li>' +
               '<li><code>cyberarkpam/InfrastructureSafe/WindowsAdmin_Prod</code></li>' +
               '</ul>'
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    /** Parse relativeKey as <SafeName>/<AccountId|AccountName>. */
    private static Map parseSafeAndToken(String relativeKey) {
        if (!relativeKey) return null
        List<String> parts = relativeKey.tokenize('/')
        if (parts.size() < 2) return null
        String safeName = parts.first()
        String accountToken = parts.drop(1).join('/') // tolerate '/' inside token just in case
        if (!safeName || !accountToken) return null
        return [safeName: safeName, accountToken: accountToken]
    }

    /**
     * Resolve a token to a single CyberArk accountId from candidates returned by PVWA search.
     * Prefers exact id match, then exact name match, then case-insensitive name match.
     */
    private static String resolveAccountId(List<Map> candidates, String token) {
        if (!token || !candidates) return null

        List<Map> idMatches = candidates.findAll { (it?.id as String) == token }
        if (idMatches.size() == 1) {
            return idMatches.first().id as String
        }

        List<Map> exactNameMatches = candidates.findAll { (it?.name as String) == token }
        if (exactNameMatches.size() == 1) {
            return exactNameMatches.first().id as String
        }

        String tokenLower = token.toLowerCase()
        List<Map> ciNameMatches = candidates.findAll { ((it?.name as String) ?: '').toLowerCase() == tokenLower }
        if (ciNameMatches.size() == 1) {
            return ciNameMatches.first().id as String
        }

        return null
    }

    /** Extract AccountId (last segment) from relativeKey: <SafeName>/<AccountId> */
    private static String extractAccountId(String relativeKey) {
        if (!relativeKey) return null
        List<String> parts = relativeKey.tokenize('/')
        if (parts.size() < 2) return null
        return parts.last()
    }
}
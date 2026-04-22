package com.cyberarkpam

import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import groovy.util.logging.Slf4j
import org.apache.http.client.methods.CloseableHttpResponse
import org.apache.http.client.methods.HttpGet
import org.apache.http.client.methods.HttpPost
import org.apache.http.conn.ssl.NoopHostnameVerifier
import org.apache.http.conn.ssl.SSLConnectionSocketFactory
import org.apache.http.conn.ssl.TrustSelfSignedStrategy
import org.apache.http.entity.StringEntity
import org.apache.http.impl.client.CloseableHttpClient
import org.apache.http.impl.client.HttpClients
import org.apache.http.ssl.SSLContextBuilder
import org.apache.http.util.EntityUtils

/**
 * CyberArkPAMAPI
 *
 * All HTTP communication with the CyberArk PVWA REST API.
 * Uses Apache HttpClient (already a test dependency in the generated build, and
 * available transitively via morpheus-plugin-api at runtime in Morpheus).
 *
 * Session management:
 *   Each public method logons → performs operation(s) → logoffs.
 *   This is intentionally simple for v1.0. A future version can cache the
 *   session token with an expiry timer to reduce overhead.
 *
 * Key PVWA endpoints:
 *   POST /PasswordVault/API/auth/{type}/Logon
 *   POST /PasswordVault/API/auth/Logoff
 *   GET  /PasswordVault/API/Safes
 *   GET  /PasswordVault/API/Accounts
 *   POST /PasswordVault/API/Accounts/{id}/Password/Retrieve
 *   POST /PasswordVault/API/Accounts
 *   POST /PasswordVault/API/Accounts/{id}/Password/Update
 */
@Slf4j
class CyberArkPAMAPI {

    /**
     * Test connectivity and authentication to the PVWA.
     * Called on integration Save to validate config before persisting.
     *
     * @return [success: Boolean, message: String]
     */
    static Map testConnection(String pvwaUrl, String authType, String username, String password, Boolean verifySsl) {
        // Early validation — surface config problems as clear messages rather than NPE/ProtocolException
        if (!pvwaUrl) {
            return [success: false, message: 'PVWA URL is not configured. Enter the base URL of your CyberArk PVWA server (e.g. https://pvwa.company.com).']
        }
        if (!username) {
            return [success: false, message: 'Username is not configured. Enter a CyberArk service account with List/Retrieve Accounts permissions.']
        }
        if (!password) {
            return [success: false, message: 'Password is not configured. Enter the password for the CyberArk service account.']
        }
        CloseableHttpClient client = buildHttpClient(verifySsl != null ? verifySsl : false)
        try {
            String token = logon(client, pvwaUrl, authType ?: 'CyberArk', username, password)
            logoff(client, pvwaUrl, token)
            return [success: true, message: "Successfully connected and authenticated to CyberArk PVWA at ${pvwaUrl}"]
        } catch (Exception e) {
            log.error("CyberArk PAM connection test failed: ${e.message}", e)
            String msg = e.message ?: e.class.simpleName
            if (msg?.contains('Target host is not specified') || msg?.contains('ProtocolException')) {
                return [success: false, message: "Invalid PVWA URL: '${pvwaUrl}'. Ensure it starts with https:// and has no trailing path (e.g. https://pvwa.company.com)."]
            } else if (msg?.contains('HTTP 401') || msg?.contains('HTTP 403') || msg?.contains('Unauthorized')) {
                // Try to extract the CyberArk ErrorCode + ErrorMessage from the response body embedded in the exception
                String cyberArkError = ''
                try {
                    def jsonStart = msg.indexOf('{')
                    if (jsonStart >= 0) {
                        def parsed = new groovy.json.JsonSlurper().parseText(msg.substring(jsonStart))
                        if (parsed?.ErrorCode) {
                            cyberArkError = " CyberArk error ${parsed.ErrorCode}: ${parsed.ErrorMessage}"
                        }
                    }
                } catch (Exception ignored) {}
                return [success: false, message: "Authentication failed for user '${username}'.${cyberArkError} Check: (1) username/password are correct, (2) Auth Type matches the account type (CyberArk or LDAP), (3) the account is not locked in CyberArk."]
            } else if (msg?.contains('Connection refused') || msg?.contains('connect timed out') || msg?.contains('UnknownHost')) {
                return [success: false, message: "Cannot reach PVWA at '${pvwaUrl}'. Check the URL is correct and the server is reachable from Morpheus."]
            } else if (msg?.contains('SSLHandshakeException') || msg?.contains('PKIX')) {
                return [success: false, message: "SSL certificate error connecting to '${pvwaUrl}'. Enable 'Ignore SSL' if using a self-signed certificate."]
            }
            return [success: false, message: "Connection failed: ${msg}"]
        } finally {
            client?.close()
        }
    }

    /**
     * List all Safes accessible to the service account.
     *
     * @return List<Map> — each map has: safeName, description, location
     */
    static List<Map> listSafes(String pvwaUrl, String authType, String username, String password, Boolean verifySsl) {
        CloseableHttpClient client = buildHttpClient(verifySsl)
        try {
            String token = logon(client, pvwaUrl, authType, username, password)
            try {
                def response = doGet(client, pvwaUrl, '/PasswordVault/API/Safes', token, [limit: '500', offset: '0'])
                List<Map> safes = []
                response?.value?.each { safe ->
                    safes << [
                        safeName   : safe.SafeName,
                        description: safe.Description ?: '',
                        location   : safe.Location ?: ''
                    ]
                }
                return safes
            } finally {
                logoff(client, pvwaUrl, token)
            }
        } finally {
            client?.close()
        }
    }

    /**
     * Discover accounts from CyberArk PAM — metadata only, no secrets retrieved.
     *
     * @param safes        Comma-separated Safe names to scope to, or null/"*" for all accessible
     * @param searchFilter Optional search string matching name/username/address
     * @return List<Map> of account metadata including a pre-built cypherKey for each account
     */
    static List<Map> listAccounts(String pvwaUrl, String authType, String username, String password,
                                   Boolean verifySsl, String safes, String searchFilter) {
        CloseableHttpClient client = buildHttpClient(verifySsl)
        try {
            String token = logon(client, pvwaUrl, authType, username, password)
            try {
                List<Map> allAccounts = []
                List<String> safeList = parseSafeList(safes)

                if (safeList) {
                    // Scoped to specific Safes — query each separately for precision
                    safeList.each { safeName ->
                        allAccounts.addAll(fetchAccountsPage(client, pvwaUrl, token, safeName, searchFilter))
                    }
                } else {
                    // No Safe filter — retrieve all accounts accessible to the service account
                    allAccounts.addAll(fetchAccountsPage(client, pvwaUrl, token, null, searchFilter))
                }

                return allAccounts
            } finally {
                logoff(client, pvwaUrl, token)
            }
        } finally {
            client?.close()
        }
    }

    /**
     * Retrieve the actual secret value (password/SSH key) for an account.
     * This is a privileged call — CyberArk logs an audit event for every retrieval.
     *
     * @param accountId  The CyberArk account ID (from listAccounts results)
     * @param reason     Optional reason string (required on platforms with dual-control enforcement)
     * @return The secret value as a String, or null if not found
     */
    static String retrieveSecret(String pvwaUrl, String authType, String username, String password,
                                  Boolean verifySsl, String accountId, String reason = null) {
        CloseableHttpClient client = buildHttpClient(verifySsl)
        try {
            String token = logon(client, pvwaUrl, authType, username, password)
            try {
                Map body = [:]
                if (reason) body.reason = reason

                def result = doPost(client, pvwaUrl, "/PasswordVault/API/Accounts/${accountId}/Password/Retrieve", token, body)
                // The API returns the password as a raw quoted JSON string — strip the surrounding quotes
                return result?.toString()?.replaceAll(/^"|"$/, '')
            } finally {
                logoff(client, pvwaUrl, token)
            }
        } finally {
            client?.close()
        }
    }

    /**
     * Onboard (add) a new account into CyberArk PAM.
     *
     * @param safeName         Target Safe
     * @param platformId       CyberArk Platform ID (e.g. 'WinServerLocal', 'UnixSSH')
     * @param accountName      Display name
     * @param address          Target system hostname/IP
     * @param accountUsername  Privileged username on the target
     * @param secretValue      Password or SSH key value
     * @return [success: Boolean, accountId: String, message: String]
     */
    static Map addAccount(String pvwaUrl, String authType, String username, String password,
                           Boolean verifySsl, String safeName, String platformId,
                           String accountName, String address, String accountUsername, String secretValue) {
        CloseableHttpClient client = buildHttpClient(verifySsl)
        try {
            String token = logon(client, pvwaUrl, authType, username, password)
            try {
                Map body = [
                    name      : accountName,
                    address   : address,
                    userName  : accountUsername,
                    platformId: platformId ?: 'WinServerLocal',
                    safeName  : safeName,
                    secretType: 'password',
                    secret    : secretValue,
                    platformAccountProperties: [:]
                ]
                def result = doPost(client, pvwaUrl, '/PasswordVault/API/Accounts', token, body)
                if (result?.id) {
                    return [success: true, accountId: result.id as String, message: 'Account onboarded successfully']
                }
                return [success: false, accountId: null, message: 'No account ID returned — check PVWA logs']
            } finally {
                logoff(client, pvwaUrl, token)
            }
        } catch (Exception e) {
            log.error("CyberArk PAM addAccount failed: ${e.message}", e)
            return [success: false, accountId: null, message: "Failed: ${e.message}"]
        } finally {
            client?.close()
        }
    }

    /**
     * Update (change) the stored password of an existing CyberArk account.
     * Uses: POST /PasswordVault/API/Accounts/{id}/Password/Update
     *
     * @return [success: Boolean, message: String]
     */
    static Map updateAccountPassword(String pvwaUrl, String authType, String username, String password,
                                      Boolean verifySsl, String accountId, String newPassword) {
        CloseableHttpClient client = buildHttpClient(verifySsl)
        try {
            String token = logon(client, pvwaUrl, authType, username, password)
            try {
                Map body = [
                    ChangeCredsForGroup: false,
                    NewCredentials     : newPassword
                ]
                doPost(client, pvwaUrl, "/PasswordVault/API/Accounts/${accountId}/Password/Update", token, body)
                return [success: true, message: 'Password updated successfully']
            } finally {
                logoff(client, pvwaUrl, token)
            }
        } catch (Exception e) {
            log.error("CyberArk PAM updateAccountPassword failed: ${e.message}", e)
            return [success: false, message: "Password update failed: ${e.message}"]
        } finally {
            client?.close()
        }
    }

    // -------------------------------------------------------------------------
    // Private — session management
    // -------------------------------------------------------------------------

    private static String logon(CloseableHttpClient client, String pvwaUrl, String authType, String username, String password) {
        String type = authType ?: 'CyberArk'
        String url = "${normalizeUrl(pvwaUrl)}/PasswordVault/API/auth/${type}/Logon"
        Map body = [username: username, password: password, concurrentSession: true]

        HttpPost request = new HttpPost(url)
        request.setHeader('Content-Type', 'application/json')
        request.setEntity(new StringEntity(JsonOutput.toJson(body), 'UTF-8'))

        CloseableHttpResponse response = client.execute(request)
        try {
            int status = response.statusLine.statusCode
            String responseBody = EntityUtils.toString(response.entity, 'UTF-8')
            if (status != 200) {
                throw new Exception("PVWA Logon failed [HTTP ${status}]: ${responseBody}")
            }
            // Token is returned as a quoted JSON string — strip the quotes
            return responseBody?.replaceAll(/^"|"$/, '')
        } finally {
            response?.close()
        }
    }

    private static void logoff(CloseableHttpClient client, String pvwaUrl, String token) {
        try {
            doPost(client, pvwaUrl, '/PasswordVault/API/auth/Logoff', token, [:])
        } catch (Exception e) {
            log.warn("CyberArk PAM Logoff failed (non-fatal): ${e.message}")
        }
    }

    // -------------------------------------------------------------------------
    // Private — account pagination
    // -------------------------------------------------------------------------

    private static List<Map> fetchAccountsPage(CloseableHttpClient client, String pvwaUrl, String token,
                                                String safeName, String searchFilter) {
        List<Map> accounts = []
        int offset = 0
        int limit = 1000

        while (true) {
            Map params = [limit: limit.toString(), offset: offset.toString()]
            if (safeName)     params.filter = "safeName eq ${safeName}"
            if (searchFilter) params.search = searchFilter

            def page = doGet(client, pvwaUrl, '/PasswordVault/API/Accounts', token, params)
            List items = page?.value ?: []

            items.each { acct ->
                accounts << [
                    id        : acct.id as String,
                    name      : acct.name ?: "${acct.userName}@${acct.address}",
                    address   : acct.address ?: '',
                    userName  : acct.userName ?: '',
                    platformId: acct.platformId ?: '',
                    safeName  : acct.safeName ?: '',
                    secretType: acct.secretType ?: 'password',
                    // Pre-built Cypher reference key — use this in automation tasks/workflows
                    cypherKey : "cyberarkpam/${acct.safeName}/${acct.id}"
                ]
            }

            // Stop paginating if we got fewer items than the page size, or no nextLink
            if (!page?.nextLink || items.size() < limit) break
            offset += limit
        }

        return accounts
    }

    // -------------------------------------------------------------------------
    // Private — HTTP helpers
    // -------------------------------------------------------------------------

    private static Object doGet(CloseableHttpClient client, String pvwaUrl, String path,
                                 String token, Map queryParams = [:]) {
        String url = "${normalizeUrl(pvwaUrl)}${path}"
        if (queryParams) {
            String qs = queryParams.collect { k, v ->
                "${URLEncoder.encode(k.toString(), 'UTF-8')}=${URLEncoder.encode(v.toString(), 'UTF-8')}"
            }.join('&')
            url = "${url}?${qs}"
        }

        HttpGet request = new HttpGet(url)
        request.setHeader('Authorization', token)
        request.setHeader('Content-Type', 'application/json')

        CloseableHttpResponse response = client.execute(request)
        try {
            int status = response.statusLine.statusCode
            String body = EntityUtils.toString(response.entity, 'UTF-8')
            if (status != 200) {
                throw new Exception("PVWA GET ${path} failed [HTTP ${status}]: ${body}")
            }
            return new JsonSlurper().parseText(body)
        } finally {
            response?.close()
        }
    }

    private static Object doPost(CloseableHttpClient client, String pvwaUrl, String path,
                                  String token, Map body) {
        String url = "${normalizeUrl(pvwaUrl)}${path}"

        HttpPost request = new HttpPost(url)
        if (token) request.setHeader('Authorization', token)
        request.setHeader('Content-Type', 'application/json')
        request.setEntity(new StringEntity(JsonOutput.toJson(body), 'UTF-8'))

        CloseableHttpResponse response = client.execute(request)
        try {
            int status = response.statusLine.statusCode
            String responseBody = EntityUtils.toString(response.entity, 'UTF-8')
            if (status >= 400) {
                throw new Exception("PVWA POST ${path} failed [HTTP ${status}]: ${responseBody}")
            }
            if (!responseBody) return null
            try {
                return new JsonSlurper().parseText(responseBody)
            } catch (Exception e) {
                // Some endpoints return a raw string (e.g. Logoff returns empty, Retrieve returns quoted string)
                return responseBody
            }
        } finally {
            response?.close()
        }
    }

    /**
     * Build an Apache HttpClient with optional SSL verification bypass for lab/self-signed cert environments.
     */
    private static CloseableHttpClient buildHttpClient(Boolean verifySsl) {
        if (!verifySsl) {
            SSLContextBuilder sslBuilder = new SSLContextBuilder()
            sslBuilder.loadTrustMaterial(null, new TrustSelfSignedStrategy())
            SSLConnectionSocketFactory sslsf = new SSLConnectionSocketFactory(
                sslBuilder.build(),
                NoopHostnameVerifier.INSTANCE
            )
            return HttpClients.custom().setSSLSocketFactory(sslsf).build()
        }
        return HttpClients.createDefault()
    }

    /**
     * Strip trailing slash from base URL.
     */
    private static String normalizeUrl(String url) {
        return url?.endsWith('/') ? url[0..-2] : url
    }

    /**
     * Parse comma-separated Safe names into a list.
     * Returns empty list if input is null, blank, or "*" (meaning all accessible Safes).
     */
    static List<String> parseSafeList(String safes) {
        if (!safes || safes.trim() == '*') return []
        return safes.tokenize(',').collect { it.trim() }.findAll { it }
    }
}
package com.cyberarkpam

import com.morpheusdata.core.Plugin

/**
 * CyberArkpamPlugin — Morpheus Plugin for CyberArk PAM (Privileged Access Manager)
 *
 * Integrates with CyberArk PAM Self-Hosted via the PVWA REST API.
 *
 * Provides:
 *   1. CyberArkPAMCypherProvider  — registers the 'cyberarkpam' Cypher mount point
 *      Usage: cyberarkpam/<SafeName>/<AccountId>
 *
 *   2. CyberArkPAMCredentialProvider — Trust Integration credential store
 *      Location: Infrastructure > Trust > Integrations > CyberArk PAM
 *      Features: connectivity test on save, account discovery per Safe, on-demand secret retrieval
 */
class CyberarkpamPlugin extends Plugin {

    @Override
    String getCode() {
        return 'cyberark-pam'
    }

    @Override
    void initialize() {
        this.setName('CyberArk PAM')
        this.setDescription('CyberArk Privileged Access Manager (PAM) integration via PVWA REST API')
        this.setAuthor('Hewlett Packard Enterprise')
        this.setSourceCodeLocationUrl('https://github.com/HewlettPackard/morpheus-cyberark-pam-plugin')
        this.setIssueTrackerUrl('https://github.com/HewlettPackard/morpheus-cyberark-pam-plugin/issues')

        // Register Cypher provider: enables cyberarkpam/ mount point
        def cypherProvider = new CyberArkPAMCypherProvider(this, this.morpheus)
        pluginProviders.put(cypherProvider.code, cypherProvider)

        // Register Credential/Trust Integration provider
        def credentialProvider = new CyberArkPAMCredentialProvider(this, this.morpheus)
        pluginProviders.put(credentialProvider.code, credentialProvider)
    }

    @Override
    void onDestroy() {
    }
}
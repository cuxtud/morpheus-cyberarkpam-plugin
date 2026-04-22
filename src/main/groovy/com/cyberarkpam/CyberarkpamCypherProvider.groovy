package com.cyberarkpam

import com.morpheusdata.core.MorpheusContext
import com.morpheusdata.core.Plugin
import com.morpheusdata.cypher.CypherModule
import com.morpheusdata.core.providers.CypherModuleProvider
import groovy.util.logging.Slf4j

/**
 * CyberArkPAMCypherProvider
 *
 * Registers the 'cyberarkpam' Cypher mount point in Morpheus.
 * Uses the CypherModuleProvider API from cypher-core 0.5.1 / morpheus-plugin-api 1.2.13.
 *
 * Cypher key format:  cyberarkpam/<SafeName>/<AccountId>
 *
 * Examples:
 *   cyberarkpam/InfrastructureSafe/12_3456789
 *   cyberarkpam/LinuxSafe/56_7891234
 *
 * In Morpheus automation tasks/templates:
 *   <%=cypher.read('cyberarkpam/InfrastructureSafe/12_3456789')%>
 */
@Slf4j
class CyberArkPAMCypherProvider implements CypherModuleProvider {

    protected MorpheusContext morpheusContext
    protected Plugin plugin

    CyberArkPAMCypherProvider(Plugin plugin, MorpheusContext morpheusContext) {
        this.plugin = plugin
        this.morpheusContext = morpheusContext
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
    String getCode() {
        return 'cyberarkpam-cypher'
    }

    @Override
    String getName() {
        return 'CyberArk PAM Cypher'
    }

    /**
     * The mount prefix for this Cypher backend.
     * Keys will be addressed as: cyberarkpam/<SafeName>/<AccountId>
     */
    @Override
    String getCypherMountPoint() {
        return 'cyberarkpam'
    }

    /**
     * Returns a new CypherModule instance, passing the current plugin config
     * so the module can call PVWA without needing a MorpheusContext reference.
     */
    @Override
    CypherModule getCypherModule() {
        Map config = getPluginConfig()
        return new CyberArkPAMCypherModule(config)
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    /** Read PVWA connection settings from plugin-level settings (Administration > Plugins). */
    private Map getPluginConfig() {
        def settings = plugin?.settings
        if (!settings?.pvwaUrl || !settings?.username) {
            log.warn('CyberArk PAM Cypher: plugin settings incomplete (pvwaUrl / username missing)')
            return [:]
        }
        return [
            pvwaUrl  : settings.pvwaUrl as String,
            authType : (settings.authType ?: 'CyberArk') as String,
            username : settings.username as String,
            password : settings.password as String,
            verifySsl: settings.verifySsl?.toString() != 'false'
        ]
    }
}
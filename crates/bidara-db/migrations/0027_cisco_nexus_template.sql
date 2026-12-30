-- Bidara 0027: template Cisco Nexus (NX-OS), hasil walk nyata
-- 2026-12-30: N3K-C3232C NX-OS 9.3(9), sysObjectID
-- 1.3.6.1.4.1.9.12.3.1.3.1697. Discovery di-gate sysObjectID
-- (enterprise 9): CISCO-ENTITY-SENSOR-MIB SFP DOM Rx/Tx dBm,
-- CISCO-PROCESS-MIB CPU, CISCO-ENHANCED-MEMPOOL-MIB memory,
-- CISCO-ENTITY-FRU-CONTROL-MIB fan/PSU/power. Template ini
-- kosmetik/organisatoris seperti template vendor lain.
BEGIN;

INSERT INTO host_templates (name)
SELECT 'Cisco Nexus'
WHERE NOT EXISTS (SELECT 1 FROM host_templates WHERE name = 'Cisco Nexus');

INSERT INTO graph_templates (name)
SELECT 'Cisco - Health'
WHERE NOT EXISTS (SELECT 1 FROM graph_templates WHERE name = 'Cisco - Health');

INSERT INTO data_queries (name, xml_path)
SELECT 'Bidara - Cisco Nexus discovery', 'bidara://discovery/cisco-nexus'
WHERE NOT EXISTS (
    SELECT 1 FROM data_queries WHERE name = 'Bidara - Cisco Nexus discovery');

COMMIT;

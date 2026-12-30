-- Bidara 0030: template TP-Link OLT + kategori Switch MikroTik.
-- Walk nyata 2026-12-30: DeltaStream DS-P7001-04 (PEN 11863)
-- IF-MIB/PON traffic, health privat CPU/mem/temp, FDB MAC count;
-- per-ONU/DOM tidak diekspos SNMP firmware ini. CRS328: bridge
-- MAC total/per-VLAN, PVID, STP port state; PoE/bonding tidak
-- dijawab model itu. Discovery di-gate sysObjectID.
BEGIN;

INSERT INTO host_templates (name)
SELECT 'TP-Link OLT'
WHERE NOT EXISTS (SELECT 1 FROM host_templates WHERE name = 'TP-Link OLT');

INSERT INTO graph_templates (name)
SELECT v.name FROM (VALUES
    ('MikroTik - Switch'),
    ('TP-Link OLT - Health'),
    ('TP-Link OLT - PON')
) AS v(name)
WHERE NOT EXISTS (SELECT 1 FROM graph_templates g WHERE g.name = v.name);

INSERT INTO data_queries (name, xml_path)
SELECT v.name, v.path FROM (VALUES
    ('Bidara - MikroTik Switch discovery', 'bidara://discovery/mikrotik-switch'),
    ('Bidara - TP-Link OLT discovery', 'bidara://discovery/tplink-olt')
) AS v(name, path)
WHERE NOT EXISTS (SELECT 1 FROM data_queries q WHERE q.name = v.name);

COMMIT;

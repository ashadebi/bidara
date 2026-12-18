-- Topologi interaktif: posisi node hasil drag (overlay di atas JSON
-- kanonik; x/y juga ditulis balik ke file topology server) dan
-- pemetaan link -> graph interface berhadapan (sisi A dan sisi B).
BEGIN;

CREATE TABLE IF NOT EXISTS topology_node_positions (
    node_id    TEXT PRIMARY KEY,
    x          DOUBLE PRECISION NOT NULL,
    y          DOUBLE PRECISION NOT NULL,
    updated_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS topology_link_graphs (
    link_key    TEXT PRIMARY KEY,          -- "<a_node>|<b_node>" urut node id
    a_node      TEXT NOT NULL,
    b_node      TEXT NOT NULL,
    graph_a_id  BIGINT REFERENCES graphs(id) ON DELETE SET NULL,
    graph_b_id  BIGINT REFERENCES graphs(id) ON DELETE SET NULL,
    updated_by  BIGINT REFERENCES users(id) ON DELETE SET NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMIT;

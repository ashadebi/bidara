-- Graph Trees full customize (seperti Cacti): item terhapus
-- mengikuti tree/parent-nya; graph/device asli tidak ikut.
-- Data impor (57 tree / 161 item) tidak diubah isinya.
BEGIN;

ALTER TABLE graph_tree_items
    DROP CONSTRAINT IF EXISTS graph_tree_items_tree_id_fkey,
    ADD CONSTRAINT graph_tree_items_tree_id_fkey
        FOREIGN KEY (tree_id) REFERENCES graph_trees(id) ON DELETE CASCADE;

ALTER TABLE graph_tree_items
    DROP CONSTRAINT IF EXISTS graph_tree_items_parent_id_fkey,
    ADD CONSTRAINT graph_tree_items_parent_id_fkey
        FOREIGN KEY (parent_id) REFERENCES graph_tree_items(id) ON DELETE CASCADE;

CREATE INDEX IF NOT EXISTS graph_tree_items_tree_position_idx
    ON graph_tree_items (tree_id, position);

COMMIT;

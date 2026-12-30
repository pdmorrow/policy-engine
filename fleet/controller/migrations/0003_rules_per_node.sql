-- Rule IDs are unique per node, not across the fleet.
--
-- The engine lets a caller choose an ID, so two nodes can have rules with the
-- same one.  With `id` alone as the key, storing the second node's rule took over
-- the first node's row, and the first node was then told to delete its rule.
--
-- SQLite can't change a primary key, so the table is copied.
CREATE TABLE rules_per_node (
    id              TEXT NOT NULL, -- A u64.
    tenant_id       TEXT NOT NULL DEFAULT 'default',
    node_id         TEXT NOT NULL REFERENCES nodes(id),
    interface_name  TEXT NOT NULL,
    direction       TEXT NOT NULL CHECK (direction IN ('ingress', 'egress')),
    src_cidr        TEXT,
    dst_cidr        TEXT,
    src_port        INTEGER,
    dst_port        INTEGER,
    protocol        TEXT NOT NULL DEFAULT 'any',
    sni_pattern     TEXT,
    quic_version    TEXT,
    src_mac         TEXT,
    dst_mac         TEXT,
    -- JSON array: [{"action":"drop","priority":0}]
    actions_json    TEXT NOT NULL DEFAULT '[]',
    -- Unix timestamp
    created_at      INTEGER NOT NULL,
    created_by      TEXT,
    -- Rule TTL: drop the rule after this many seconds have elapsed since created_at
    expires_after_secs INTEGER,
    -- JSON weekly schedule (when NULL the rule is always active)
    schedule_json      TEXT,
    PRIMARY KEY (node_id, id)
);

INSERT INTO rules_per_node
    (id, tenant_id, node_id, interface_name, direction, src_cidr, dst_cidr,
     src_port, dst_port, protocol, sni_pattern, quic_version, src_mac, dst_mac,
     actions_json, created_at, created_by, expires_after_secs, schedule_json)
SELECT
     id, tenant_id, node_id, interface_name, direction, src_cidr, dst_cidr,
     src_port, dst_port, protocol, sni_pattern, quic_version, src_mac, dst_mac,
     actions_json, created_at, created_by, expires_after_secs, schedule_json
FROM rules;

DROP TABLE rules;
ALTER TABLE rules_per_node RENAME TO rules;

-- The primary key covers lookups by node.
CREATE INDEX idx_rules_id ON rules(id);
CREATE INDEX idx_rules_node_iface ON rules(node_id, interface_name, direction);
CREATE INDEX idx_rules_tenant ON rules(tenant_id);

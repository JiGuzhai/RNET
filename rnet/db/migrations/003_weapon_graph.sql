-- 003_weapon_graph
--
-- 武器库的 DB 真相源：weapon_nodes / weapon_edges。
-- schema.sql 必须保持与 ARTEX 字节一致，所以本增量放 migrations。
-- 初始数据从当时 weap/manifest.json 的 7 个工具迁移，并增加一个
-- host-layer 能力节点，作为 requires 边的合法目标（共 8 个节点）。

CREATE TABLE IF NOT EXISTS weapon_nodes (
  id bigserial PRIMARY KEY,
  name text NOT NULL UNIQUE,
  kind text NOT NULL,
  version text DEFAULT '',
  summary text DEFAULT '',
  usage text DEFAULT '',
  path text DEFAULT '',
  source text DEFAULT '',
  effects jsonb DEFAULT '[]'::jsonb,
  authority text DEFAULT 'normal',
  state text NOT NULL DEFAULT 'missing',
  host_layer boolean DEFAULT false,
  enabled boolean DEFAULT true,
  task_ids bigint[] DEFAULT '{}',
  created_at timestamptz DEFAULT now(),
  updated_at timestamptz DEFAULT now()
);

CREATE TABLE IF NOT EXISTS weapon_edges (
  id bigserial PRIMARY KEY,
  from_id bigint NOT NULL REFERENCES weapon_nodes(id) ON DELETE CASCADE,
  to_id   bigint NOT NULL REFERENCES weapon_nodes(id) ON DELETE CASCADE,
  rel text NOT NULL,
  note text DEFAULT '',
  created_at timestamptz DEFAULT now(),
  UNIQUE(from_id, to_id, rel)
);

CREATE INDEX IF NOT EXISTS idx_weapon_nodes_kind ON weapon_nodes(kind);
CREATE INDEX IF NOT EXISTS idx_weapon_nodes_state ON weapon_nodes(state);
CREATE INDEX IF NOT EXISTS idx_weapon_edges_from ON weapon_edges(from_id);
CREATE INDEX IF NOT EXISTS idx_weapon_edges_to ON weapon_edges(to_id);

INSERT INTO weapon_nodes
  (name, kind, version, summary, usage, path, source, effects, authority, state, host_layer, enabled)
VALUES
  ('httpx', 'web-recon', 'v1.13.0', 'HTTP 探测：状态码/标题/技术栈',
   'httpx -l urls.txt -title -tech-detect', 'bin/httpx.exe',
   'github:projectdiscovery/httpx', '["net-connect"]'::jsonb, 'normal', 'installed', false, true),
  ('ffuf', 'fuzz', '2.3.0', '目录与参数 fuzz',
   'ffuf -w wordlists/common.txt -u https://target/FUZZ', 'bin/ffuf.exe',
   'github:ffuf/ffuf', '["net-connect"]'::jsonb, 'normal', 'installed', false, true),
  ('nmap', 'host-scan', '7.92', '端口与服务识别（仅限 scope 内显式 IP/CIDR）',
   'nmap -sV -Pn --top-ports 100 <scope 内 IP>', 'bin/nmap/nmap.exe',
   'nmap.org', '["net-connect","host-layer"]'::jsonb, 'dangerous', 'installed', true, true),
  ('impacket', 'ad-attack', '0.13.1', 'SMB/LDAP/Kerberos 攻击套件（仅限 scope 内显式 IP）',
   'secretsdump.py -just-dc <domain>/<user>@<scope 内 IP>',
   '', 'pypi:impacket', '["net-connect","exec","host-layer"]'::jsonb,
   'dangerous', 'installed', true, true),
  ('naabu', 'host-scan', '', '快速端口扫描（主机层，暂不安装）',
   'naabu -host target', 'bin/naabu.exe', 'github:projectdiscovery/naabu',
   '["net-connect","host-layer"]'::jsonb, 'dangerous', 'missing', true, true),
  ('hydra', 'brute-force', '', '在线口令爆破（主机层，暂不安装）',
   'hydra -l user -P wordlists/pass.txt target ssh', 'bin/hydra.exe', 'system',
   '["net-connect","exec","host-layer"]'::jsonb, 'dangerous', 'missing', true, true),
  ('masscan', 'host-scan', '', '高速端口扫描（主机层，暂不安装）',
   'masscan -p1-65535 target', 'bin/masscan.exe', 'system',
   '["net-connect","host-layer"]'::jsonb, 'dangerous', 'missing', true, true),
  ('host-layer', 'capability', '', '主机层能力（requires 边的目标）',
   '', '', '', '[]'::jsonb, 'normal', 'missing', true, true)
ON CONFLICT (name) DO NOTHING;

INSERT INTO weapon_edges (from_id, to_id, rel, note)
SELECT n.id, h.id, 'requires', '需要主机层能力'
FROM weapon_nodes n
JOIN weapon_nodes h ON h.name = 'host-layer'
WHERE n.name IN ('nmap', 'naabu', 'masscan')
ON CONFLICT (from_id, to_id, rel) DO NOTHING;

INSERT INTO weapon_edges (from_id, to_id, rel, note)
SELECT i.id, h.id, 'provides', 'smb / ldap / kerberos'
FROM weapon_nodes i
JOIN weapon_nodes h ON h.name = 'host-layer'
WHERE i.name = 'impacket'
ON CONFLICT (from_id, to_id, rel) DO NOTHING;
v1.0.0 — 首次发布

- 落地 `supabase_rls_audit.py`：脚本（扫 SQL 迁移 + 生成补丁 SQL + 线上核对查询）
- 覆盖的坑：AI 用 SQL 在 migrations 里 create table，表建好、页面也通了，但 RLS 从来没开。Supabase 的 publishable key 本来就摆在浏览器里，于是任何人拿这把公开钥匙就能读写整张表；你用一个自己的账号测，永远看不出问题。
- 用法与边界见 README。

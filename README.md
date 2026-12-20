# AI 建的表谁都能读

**30 秒列出哪些表、视图拿公开 key 就能读写，并生成能直接执行的补丁 SQL。**

## 你会遇到的情况

AI 用 SQL 在 migrations 里 `create table`，表建好、页面也通了，但 RLS 从来没开。Supabase 的 publishable key 本来就摆在浏览器里，于是任何人拿这把公开钥匙就能读写整张表；你用自己的账号测，永远看不出问题。

还有三个更隐蔽的版本，报同样的错、看起来都对：

- **policy 给了 `anon`**：`create policy ... to anon using (true)`，RLS 是开的，等于没开；
- **policy 没写 `to` 子句**：Postgres 默认落到 `PUBLIC`，匿名访问照样命中；
- **视图绕过 RLS**：`create view public.v as select ...` 以视图属主身份运行，明明底表开了 RLS，视图照样把整表读出来（Supabase 文档要求 `security_invoker = true`）。

## 为什么现成做法不够

Supabase 官方口径：dashboard 点出来的表会自动开 RLS，SQL 建的表必须自己开，而 AI 写的就是 SQL。真实事故：Moltbook 前端带 Supabase key + 没开 RLS，150 万个 agent token、3.5 万个邮箱被读出。多篇 2026 审计文章把这条列为 AI 应用上线前第一号阻断项。现有方案要么是云端 linter（得进 dashboard 点），要么是通用 secret 扫描，没人扫你的 migrations。

## 30 秒用起来

1. `python3 supabase_rls_audit.py .`（默认扫所有 `.sql` 迁移 + `src/app/pages/components/lib/...` 下的前端代码）
2. 看结论：每张表标 `RLS off`、`RLS on but no policy`、`USING(true)`、`to anon`，每张视图标有没有 `security_invoker`
3. `--fix` 生成 `rls_patch.sql`：逐表 `enable row level security`，视图补 `security_invoker = true`，并在注释里给出最小 policy 示例（要不要用、条件怎么写，你确认后再执行）
4. `--runtime-sql` 打印线上查询，粘到 Supabase SQL Editor 对一遍真实值
5. 拿第二个测试账号 + 未登录状态各点一遍，看不到别人的行才算过；接 `--fail-on findings` 进 CI 卡口

```bash
python3 supabase_rls_audit.py .                       # 人看
python3 supabase_rls_audit.py . --json                # 给 CI / 脚本吃
python3 supabase_rls_audit.py . --fix --runtime-sql   # 出补丁 + 线上核对 SQL
python3 supabase_rls_audit.py . --fail-on never       # 只看报告，永远 exit 0
```

## 判定标准（看到什么、算不算过）

| 现象 | 判定 | 为什么 |
| --- | --- | --- |
| `create table` 后没有 `enable row level security` | HIGH | 公开 key 直接读写整表 |
| RLS 开了但一条 policy 都没有 | HIGH | 今天锁死，等哪天补一条 grant 就整体敞开；且通常说明迁移没写完 |
| policy `using (true)` / `with check (true)`，且 `to anon` 或没写 `to` | HIGH | 匿名即可读写，RLS 形同虚设 |
| policy `using (true)` 但 `to authenticated` | MED | 任何一个登录用户（含被盗会话）读全表 |
| policy `to anon`，条件不是 `true`（如 `using (user_id = auth.uid())`） | MED | anon 的 `auth.uid()` 是 NULL，这条 policy 永远不生效，通常说明角色写错（该给 `authenticated`） |
| `grant select/insert/update/delete ... to anon` | HIGH | 绕过 policy 直接把表授权出去 |
| 视图没写 `security_invoker = true` | HIGH | 以属主身份读底表，RLS 被绕过 |
| 前端文件里出现 `service_role` / `sb_secret_` / 硬编码 JWT | HIGH | 这把钥匙能绕过所有 RLS，出现在浏览器包里等于全公开 |
| 同样的变量只出现在 `"use server"` / `server-only` 文件 | 不报 | 服务端用 service_role 是正常做法 |

## 退出码

- `0` — 没发现 HIGH / MED
- `1` — 有 HIGH 或 MED（`--fail-on never` 时不触发）
- `2` — 路径不是目录 / 补丁写不出来（配置问题，别当“没问题”）

## 怎么读输出

```text
scanned 1 SQL file(s) and 1 client file(s): 5 table(s), 1 view(s)
  leads          RLS on, 1 policy, USING(true), to anon   (supabase/migrations/002.sql)
[HIGH] leads
        policy uses USING(true)/WITH CHECK(true) and is reachable by anon — RLS is on but does nothing
        at supabase/migrations/002.sql:9
```

先看 `HIGH` 条数（这就是“现在能不能被读空”），再看每张表的 `RLS on / RLS off`，最后才看文件名——结论已经写在前两行。

## 文件

- `supabase_rls_audit.py` — 单文件脚本，零依赖（Python 3.8+）
- `LICENSE` — MIT

## 边界

- 只在本地跑，读代码、打印结论；除显式加 `--fix` 外不改任何文件。
- 不联网、不上传任何内容；`--runtime-sql` 只打印 SQL，不替你连库。
- 只认代码里能看到的迁移；在 dashboard 手点出来的表脚本看不见，用 `--runtime-sql` 对线上。
- 不替你决定业务权限，只回答「有没有、几处、哪一行」。

## 常见问题

1. **dashboard 显示 RLS 已开，脚本还说没开？** dashboard 看的是当前库，脚本看的是 migrations。线上手点开过、migration 里没写，换个环境重建就没了；以 migration 为准。
2. **`--runtime-sql` 打印的是什么？** 两段只读查询：`pg_tables.rowsecurity` 列每张公开表开没开 RLS，`pg_policies` 列每条 policy 的 `roles`/`qual`/`with_check`（看到 `true` 就是没拦）。
3. **`rowsecurity = false` 意味着什么？** 这张表对 `anon`/`authenticated` 全开，浏览器里的 publishable key 直接就能读写。
4. **有 policy 但 `qual = true` 算过吗？** 不算。`using(true)` 等于公开读，只有带 `auth.uid()` 之类条件的才算真隔离。
5. **表本来就要公开读怎么办？** 显式写 policy 并在 SQL 里注释原因，别图省事 `using(true)`，也别把 `user_id`、邮箱这类列一起放出去。
6. **`--fix` 会不会盖掉我已有的 policy？** 不会。它只输出 `enable row level security`、视图的 `security_invoker` 和 WARNING 注释，不删不改任何已有 policy。
7. **`"public"."orders"` 这种带引号的写法会被扫到吗？** 会。标识符里的引号、反引号、方括号都会先归一再比对，`public.` 前缀可写可不写。
8. **为什么前端文件里的 `NEXT_PUBLIC_` 变量被判 HIGH？** `NEXT_PUBLIC_*` 会原样打进浏览器包，变量名写着 SECRET 就说明设计错了，改回服务端读。
9. **CI 里怎么用？** `python3 supabase_rls_audit.py . --fail-on findings`，发现 HIGH/MED 就 exit 1；想先只观察就加 `--fail-on never`。
10. **扫不到我的表？** 只扫 `*.sql`；迁移在其它目录就显式给路径，比如 `python3 supabase_rls_audit.py supabase/migrations`。

## English

`supabase-rls-audit` is a single-file, dependency-free checker for Supabase objects that AI-written SQL left open to the publishable (anon) key.

It reads your `migrations/*.sql` plus client code, and reports four things the usual linters miss: a table whose `enable row level security` never landed; RLS enabled with no policy; a policy that is `using(true)` **and** reachable by `anon` (including a policy with no `to` clause, which defaults to `PUBLIC`); and a view created without `security_invoker = true`, which runs with the owner's rights and bypasses RLS. A `grant ... to anon` and a `service_role` key inside client-reachable code are reported too, while legitimate use behind `"use server"` / `server-only` is not flagged.

Output is a per-table state line plus `[HIGH]`/`[MED]` findings with `file:line`. `--fix` writes `rls_patch.sql` (`enable row level security`, `alter view ... set (security_invoker = true)`, a commented example policy); `--runtime-sql` prints the `pg_tables` / `pg_policies` queries to confirm the live database; `--json` is for CI; exit codes are `0` clean, `1` findings, `2` path or write problem. Python 3.8+, MIT.

## 许可

MIT

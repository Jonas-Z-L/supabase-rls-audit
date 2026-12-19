# AI 建的表谁都能读

**30 秒列出哪些表拿公开 key 就能读写，并生成能直接执行的补丁 SQL。**

## 你会遇到的情况

AI 用 SQL 在 migrations 里 create table，表建好、页面也通了，但 RLS 从来没开。Supabase 的 publishable key 本来就摆在浏览器里，于是任何人拿这把公开钥匙就能读写整张表；你用一个自己的账号测，永远看不出问题。

## 为什么现成做法不够

Supabase 官方口径：dashboard 点出来的表会自动开 RLS，SQL 建的表必须自己开，而 AI 写的就是 SQL。真实事故：Moltbook 前端带 Supabase key + 没开 RLS，150 万个 agent token、3.5 万个邮箱被读出。多篇 2026 审计文章把这条列为 AI 应用上线前第一号阻断项。现有方案要么是云端 linter（得进 dashboard 点），要么是通用 secret 扫描，没人扫你的 migrations。

## 30 秒用起来

1) 跑 python3 supabase_rls_audit.py .（默认扫所有 .sql 与 src 下的 client 代码）
2) 看输出：每张表是 RLS 没开、开了没 policy、还是 policy 写了 using(true)
3) 加 --fix 生成 rls_patch.sql：逐表 enable row level security，并在注释里给出最小 policy 示例（要不要用、条件怎么写，你确认后再执行）
4) 加 --runtime-sql 打印线上查询，粘到 Supabase SQL Editor 对一遍真实值
5) 拿第二个测试账号和未登录状态各点一遍，看不到别人的行才算过

## 文件

- `supabase_rls_audit.py` — 脚本（扫 SQL 迁移 + 生成补丁 SQL + 线上核对查询）

## 边界

- 只在本地跑，读代码、打印结论；除显式加 `--fix` 外不改任何文件。
- 不联网、不上传任何内容；需要联网的地方会在正文里写清楚。
- 结论以「有/没有、几处、哪一行」回答，避免看完还得自己判断。

## 适合谁

在做 supabase, postgres, row-level-security 相关的事、被同一个坑坑过一次以上的人。

## 常见问题（线上核对怎么读）

- **dashboard 显示 RLS 已开，脚本还说没开？** dashboard 看的是当前库，脚本看的是 migrations。线上手点开过、migration 里没写，换个环境重建就没了；以 migration 为准。
- **`--runtime-sql` 打印的是什么？** 两段只读查询：`pg_tables.rowsecurity` 列每张公开表开没开 RLS，`pg_policies` 列每条 policy 的 `qual`/`with_check`（看到 `true` 就是没拦）。
- **`rowsecurity = false` 意味着什么？** 这张表对 `anon`/`authenticated` 全开，浏览器里的 publishable key 直接就能读写。
- **有 policy 但 `qual = true` 算过吗？** 不算。`using(true)` 等于公开读，只有带 `auth.uid()` 之类条件的才算真隔离。
- **表本来就要公开读怎么办？** 显式写 policy 并在 SQL 里注释原因，别图省事 `using(true)`，也别把 `user_id`、邮箱这类列一起放出去。
- **`--fix` 会不会盖掉我已有的 policy？** 不会。它只对「没开 RLS」或「开了但没可用 policy」的表输出 `enable row level security`，对 `using(true)` 的表只打一条 WARNING 注释，不删不改任何已有 policy。

## English

`supabase-rls-audit` is a single-file, dependency-free checker for Supabase tables shipped without row level security.
It reads your `migrations/*.sql` (and client code that uses the anon key), prints each table as
"RLS off / RLS on but no policy / policy is `using(true)`", and exits non-zero so CI or a pre-commit
hook can gate on it. `--fix` writes `rls_patch.sql` with `enable row level security` plus a commented
example policy (`user_id = auth.uid()`) for you to review; `--runtime-sql` prints `pg_tables` / `pg_policies`
queries to confirm the live database.

## 许可

MIT

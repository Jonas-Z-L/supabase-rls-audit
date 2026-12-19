# AI 建的表谁都能读

**30 秒列出哪些表拿公开 key 就能读写，并生成能直接执行的补丁 SQL。**

## 你会遇到的情况

AI 用 SQL 在 migrations 里 create table，表建好、页面也通了，但 RLS 从来没开。Supabase 的 publishable key 本来就摆在浏览器里，于是任何人拿这把公开钥匙就能读写整张表；你用一个自己的账号测，永远看不出问题。

## 为什么现成做法不够

Supabase 官方口径：dashboard 点出来的表会自动开 RLS，SQL 建的表必须自己开，而 AI 写的就是 SQL。真实事故：Moltbook 前端带 Supabase key + 没开 RLS，150 万个 agent token、3.5 万个邮箱被读出。多篇 2026 审计文章把这条列为 AI 应用上线前第一号阻断项。现有方案要么是云端 linter（得进 dashboard 点），要么是通用 secret 扫描，没人扫你的 migrations。

## 30 秒用起来

1) 跑 python3 supabase_rls_audit.py .（默认扫所有 .sql 与 src 下的 client 代码）
2) 看输出：每张表是 RLS 没开、开了没 policy、还是 policy 写了 using(true)
3) 加 --fix 生成 rls_patch.sql：逐表 enable，再补最小 policy（user_id = auth.uid()）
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

## English

`supabase-rls-audit` is a single-file, dependency-free checker for supabase, postgres, row-level-security.
Drop it into your repo and run it before you commit: it prints the problem with file names and
line numbers, and exits non-zero, so a pre-commit hook or CI step can gate on it.

## 许可

MIT

# skills.sh 汚染（2026-12）点検スキル

2026-12-21 に JFrog が報告した、skills.sh のランキング上位に悪性スキルが載っていた件（LeaderboardCoup キャンペーン）について、手元の端末に悪性スキルが入っていないか、実行されていないかを点検するエージェントスキルです。

An agent skill that checks, read-only, whether a Mac or Windows machine has installed or run a malicious skill from the LeaderboardCoup campaign on skills.sh (reported by JFrog on 2026-12-21). The instructions are in Japanese.

- 対象: Mac、Windows（WSL を含む）
- 点検するもの: スキルの置き場所（GitHub Copilot と VS Code 拡張機能のスキルを含む）、`npx skills` のロックファイル、Claude Code / Codex の実行ログ、GitHub Copilot のログ（Copilot CLI と VS Code のチャット。形式は解析せず、コマンドらしい文字列を探して要確認として出します）、シェル履歴。Windows では、落とされた実行ファイルと起動の痕跡（レジストリ、Prefetch）も見ます。
- 読み取りだけで、ファイルの変更や削除はしません。点検スクリプトはネットワークに出ません（点検の前に JFrog の IOC 一覧を取得するときだけ通信します）。
- 一致がなくても、安全が保証されるわけではありません。見ていない範囲は `SKILL.md` の「点検の範囲外」にあります。

元の記事: [JFrog Security Research](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) / [Vercel のセキュリティ告知](https://vercel.com/kb/bulletin/security-bulletin-malicious-agent-skills-listed-on-skills-sh)

## インストール

GitHub のアカウントは不要です。Node.js 22.20 以上が必要です。

```bash
npx skills add atamaplus-public/agent-skills --skill skills-sh-incident-check-2026-12 -g
```

- `-g` を付けると、ユーザー全体（全プロジェクト共通）に入ります。
- 入れるエージェントを決めたい場合は `-a claude-code` などを足します。
- Node.js がない場合は、このリポジトリを ZIP でダウンロードし（GitHub の「Code」→「Download ZIP」、アカウント不要）、`skills/skills-sh-incident-check-2026-12/` をフォルダごと `~/.claude/skills/` などエージェントのスキル置き場にコピーしても使えます。

## 使い方

エージェント（Claude Code など）に次のように頼みます。

> skills.sh の汚染を点検して

エージェントが OS と作業用ディレクトリ、結果の報告先を聞き、JFrog の IOC 一覧を取得してから点検スクリプトを実行し、結果と次の対応を表にまとめます。

エージェントを使わずにスクリプトを直接実行することもできます。手順は [`SKILL.md`](skills/skills-sh-incident-check-2026-12/SKILL.md) の「手順」にあります。

| OS | スクリプト | 必要なもの |
|---|---|---|
| Mac | `scripts/check_agent_skills_mac.py` | macOS 標準の `python3` |
| Windows | `scripts/check_agent_skills_windows.ps1` | 標準の PowerShell 5.1（Python 不要） |
| Windows（予備）/ WSL | `scripts/check_agent_skills_windows.py` | Python 3.8 以上 |

点検が終わったら、このスキル自体は消してかまいません。

```bash
npx skills remove skills-sh-incident-check-2026-12 -g
```

## IOC について

点検に使う IOC のうち、JFrog が公開している CSV 2 本（surge.sh の配布元と GitHub の `-kit` リポジトリの一覧）は、このリポジトリに含めていません。JFrog のサイト利用条件が、書面の許可なく内容を複製・再配布することを認めていないためです。点検の前に JFrog の公開 URL から取得します（取得先と手順は [`iocs/README.md`](skills/skills-sh-incident-check-2026-12/iocs/README.md)）。

配布元の一覧はスクリプトにも入れていません。CSV を取得できない、または読めないときは、ハッシュや文字列などの点検だけを行い、結果は `RESULT: INCOMPLETE`（点検できていない）になります。「一致なし」とは表示しません。

### 出典

- [JFrog Security Research の記事](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)（キャンペーンの解説と IOC）
- JFrog の IOC 一覧（CSV）
  - surge.sh の配布元: https://research.jfrog.com/leaderboardcoup-skills-sh-campaign-windows-infostealer-campaign-skills.csv
  - GitHub の `-kit` リポジトリ: https://research.jfrog.com/leaderboardcoup-skills-sh-campaign-github-kit-skills.csv
- [Vercel のセキュリティ告知](https://vercel.com/kb/bulletin/security-bulletin-malicious-agent-skills-listed-on-skills-sh)

## ライセンス

[MIT License](LICENSE)（Copyright (c) 2026 atama plus Inc.）。JFrog の記事・IOC 一覧から得たデータ（スクリプト内のハッシュ・文字列など、取得する CSV を含む）は MIT の対象外で、JFrog の利用条件に従います。

## 注意

- 一時的な対応用のスキルです。収束後にこのリポジトリから削除する予定です。
- 点検結果は無保証です。感染の疑いがある場合は、所属組織のセキュリティ担当に相談してください。
- 結果には、作業用リポジトリのパスやユーザー名が含まれることがあります。公開の場に貼らないでください。

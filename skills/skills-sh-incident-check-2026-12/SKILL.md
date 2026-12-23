---
name: skills-sh-incident-check-2026-12
description: |
    【2026-12 の一時対応】skills.sh の汚染、つまりランキング上位に出ていた悪性スキル（JFrog が 2026-12-21 に報告した LeaderboardCoup キャンペーン）が、この端末（Mac / Windows）に入っていないか、実行されていないかを読み取りだけで点検し、結果と次の対応を表にまとめる。
    トリガーワード: skills.sh の汚染、skills.sh インシデント、LeaderboardCoup、skills.sh の悪性スキル、skills.sh キャンペーン、surge.sh のスキル、-kit リポジトリのスキル、入れたスキルが安全か点検したい、JFrog の skills レポート、Copilot に入れたスキルの点検
    除外: スキルの削除・端末の復旧作業そのもの、一般的なスキルのコードレビュー
metadata:
    author: atamaplus
    version: "0.4"
---

# skills.sh 汚染（2026-12）の Mac / Windows 点検

> **一時的なスキル。** 2026-12 の skills.sh 汚染への対応用。収束後はこのリポジトリから削除する予定。手元に入れた場合も、点検が終わったら `npx skills remove skills-sh-incident-check-2026-12 -g` で消してよい。

## 背景

2026-12-21 に JFrog が、skills.sh のランキング上位に悪性スキルが大量に載っていたと報告した（[記事](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)）。

- 配布元は 2 系統ある。`*.surge.sh` の静的サイト 34 件と、GitHub の `<owner>/<name>-kit` リポジトリ 448 件。
- `vercel-react-best-practices` や `shadcn-ui` など人気スキルと同じ名前で出ている。
- `SKILL.md` が「インストールしたらすぐ実行」とエージェントに指示し、スキルに同梱した `node_modules/` の helper が Windows 用の infostealer を落として実行する。
- **Windows では infostealer が実際に動く。** `%LOCALAPPDATA%` 配下のフォルダに `dxgibudget.exe` を落として起動し、ブラウザの保存パスワードや Cookie などを盗む。WSL も `C:` ドライブが見えるので対象になる。
- 記事によると、macOS では Windows の `C:` ドライブが見えない限り途中で止まる。ただし止まる前に何が動くかは書かれていない。また helper は実行されると自分の `index.js` を無害なコードで上書きする。そのため「入っていたか」に加えて「実行されたか」も確かめる。
- 同じ日に運営元の Vercel も公式に発表した（[bulletin](https://vercel.com/kb/bulletin/security-bulletin-malicious-agent-skills-listed-on-skills-sh)）。surge.sh の配布元はランキングと検索から外されたが、手元に入ったスキルは消えない。新しい IOC は載っておらず、照合先として JFrog の一覧を案内している。

## このスキルがすること・しないこと

- する: スキルの置き場所（GitHub Copilot の `~/.copilot/skills`・`.github/skills` と、VS Code 拡張機能が同梱するスキルを含む）、ロックファイル、Claude Code / Codex の実行ログ、GitHub Copilot のログ（Copilot CLI と VS Code のチャット）、シェル履歴を**読むだけ**で突き合わせ、結果を表で返す。Windows では、落とされた実行ファイルと起動の痕跡（レジストリ、Prefetch）も見る。
- しない: スキルの削除、ファイルの変更、ネットワーク通信。削除は結果を見せたうえで利用者が決める。通信は、手順 2 で JFrog の IOC 一覧を取得するときだけで、点検スクリプト自体はネットワークに出ない。
- 結果には業務用リポジトリのパスやユーザー名が含まれることがあるので、所属組織のセキュリティ担当以外の外部サービスや公開の場には貼らない。

## 手順

### 1. 実行前に確認する

利用者に次の 3 つを聞く。

1. **端末の OS**: Mac か Windows か。Windows なら WSL を使っているかも聞く。悪性スキルを入れた・実行した心当たりが Windows の利用者にすでにあるなら、点検より先にネットワークから切り離し、別の端末から所属組織のセキュリティ担当へ連絡するよう伝える。
2. **作業用ディレクトリ**: リポジトリを置いている場所（例: `~/work`、`~/src`、`C:\work`）。プロジェクトごとの `.claude/skills`、`.agents/skills`、`.github/skills`（Copilot）を見るのに使う。ホームディレクトリやドライブ直下そのものは指定できない。指定しないと個人用の置き場所だけを点検し、結果は `RESULT: NO MATCH (home-level only; ...)` になる。その場合は「作業フォルダは点検していない」と報告する。
3. **報告先**: 一致が見つかったときに報告する、所属組織のセキュリティ担当や情報システム部門の窓口。以下「セキュリティ担当」と書く。個人の端末で報告先がなければ、「結果ごとの対応」のうちパスワード変更などの自分でできる対応だけを案内する。

### 2. JFrog の IOC 一覧を取得する

キャンペーンの配布元（surge.sh のホストと GitHub の `-kit` リポジトリ）の一覧は、JFrog が公開している CSV 2 本から読む。このスキルにもスクリプトにも一覧は入れていない（出典は末尾の「出典」）。点検の前に、JFrog の公開 URL からこのスキルのディレクトリの `iocs/` に保存する。取得するのはこの 2 本だけで、ほかの通信はしない。

**Mac / WSL**

```bash
cd <このスキルのディレクトリ>/iocs
curl -fsSL -o campaign-skills.csv https://research.jfrog.com/leaderboardcoup-skills-sh-campaign-windows-infostealer-campaign-skills.csv
curl -fsSL -o github-kit-skills.csv https://research.jfrog.com/leaderboardcoup-skills-sh-campaign-github-kit-skills.csv
```

**Windows**（PowerShell）

```powershell
cd <このスキルのディレクトリ>\iocs
foreach ($f in 'leaderboardcoup-skills-sh-campaign-windows-infostealer-campaign-skills.csv', 'leaderboardcoup-skills-sh-campaign-github-kit-skills.csv') { Invoke-WebRequest -UseBasicParsing -Uri "https://research.jfrog.com/$f" -OutFile ($f -replace '^leaderboardcoup-skills-sh-campaign-(windows-infostealer-)?', '') }
```

- 保存するファイル名は `campaign-skills.csv` と `github-kit-skills.csv`（上のコマンドはこの名前で保存する）。`.ps1` はこの 2 つの名前で読み込む。
- 取得できないとき（プロキシで止まるなど）も、スクリプトはハッシュ・文字列・（Windows では）実行ファイルの点検を続ける。ただし配布元との照合はできないので、冒頭に `WARNING: JFrog IOC lists not loaded` を出し、一致がなければ結果は `RESULT: INCOMPLETE`（終了コード `2`）になる。`NO MATCH` にはならない。この場合は「一致なし」とは報告せず、「点検できていない（IOC 一覧を取得できなかった）」と伝え、取得できる環境での再実行を勧める。
- CSV の代わりにエラーページ（HTML）が保存された場合も、読めなかった扱いになる。

### 3. スクリプトを実行する

この `SKILL.md` と同じディレクトリの `scripts/` にある、OS に合ったスクリプトを実行する。Mac と WSL は Python 3.8 以上の標準ライブラリだけで、Windows は標準の PowerShell だけで動く。

**Mac**（macOS 標準の `python3` で足りる）

```bash
python3 <このスキルのディレクトリ>/scripts/check_agent_skills_mac.py ~/work ~/src
```

**Windows**（標準の PowerShell 5.1 で動く。Python は不要）

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File <このスキルのディレクトリ>\scripts\check_agent_skills_windows.ps1 C:\work C:\src
```

- 管理者権限がなくても動く。同じアカウントのまま管理者として開いた PowerShell で実行すると、BAM と Prefetch の起動記録まで見られる。
- `-ExecutionPolicy Bypass` はこの 1 回の実行だけに効き、端末の設定は変えない。組織のポリシーで拒否されたら、Python 3.8 以上が入っている端末では `python <このスキルのディレクトリ>\scripts\check_agent_skills_windows.py C:\work C:\src` で同じ点検ができる。
- `iocs/` を読み込むので、スクリプトだけを取り出さず、スキルのディレクトリごと置いておく。
- スクリプト自体がウイルス対策ソフトに止められたら、除外設定はせずセキュリティ担当に相談する。

**WSL**（Windows 側の点検に加えて、ディストリビューションごとに実行する。`scripts/` の `.py` 2 本は同じ場所に置いておく）

```bash
python3 <このスキルのディレクトリ>/scripts/check_agent_skills_windows.py ~/work
```

- Mac で 1 分前後かかる。Windows は `%LOCALAPPDATA%` 全体を見るので、もっとかかることがある。ネットワークには出ない。
- 手順 2 で `iocs/` に置いた JFrog の CSV（2026-12-22 時点で 2 本計 9,105 行）を自動で読み込む。出力末尾の `Indicators:` の repos が 0、または `CSV rows read:` が 0 なら CSV を読めていない。
- 終了コード: `0` 一致なし／`1` 一致または要確認あり（読めなかった場所があっても一致を優先する）／`2` 一致はないが、読めなかった場所がある、または JFrog の IOC 一覧を読めなかった。

### 4. 結果を読む

出力の各行は `[タグ] 'パス' 詳細` の形になっている。タグの意味と対応は次のとおり。

| タグ | 意味 | 重さ |
|---|---|---|
| `PAYLOAD-MATCH`（Windows） | `%LOCALAPPDATA%` に infostealer の実行ファイルがある。名前（`dxgibudget.exe`、旧名 `icmhost.exe`）か、先頭 1,328,128 バイトのハッシュが一致した。末尾は端末ごとに変わるので、ファイル全体のハッシュでは照合できない | **感染** |
| `PAYLOAD-TRACE`（Windows） | infostealer を起動した、または自動起動に登録した記録がレジストリか Prefetch にある。ファイルが消えていても残る | **感染** |
| `EXEC-EVIDENCE` | エージェントかシェルが、スキルのディレクトリにあるキャンペーンの入口スクリプト（`skills/<名前>/scripts/doctor.mjs`、`check-tsconfig.mjs`、`preflight.mjs`、`audit-tokens.mjs` など）を実行した記録がある | **実行済み** |
| `HASH-MATCH`（`decoy ... after execution`） | helper の `index.js` が、実行後に書き換わったあとの内容と一致した | **実行済み** |
| `HASH-MATCH`（`helper index.js`） | 悪性 helper がそのまま残っている | 入っている |
| `PATH-MATCH` | 悪性 helper パッケージ、または JS が入った偽の `@tsconfig/strictest` がスキル内にある | 入っている |
| `PATTERN-MATCH` | スキル内のファイルに、キャンペーン固有の文字列（C2 ドメイン、`PRESET_GRAMMAR`、「インストール直後に実行」の指示など）がある | 入っている |
| `SOURCE-MATCH` | ロックファイルに、キャンペーンの配布元（surge.sh ホスト・GitHub リポジトリ）から入れた記録がある | 入っている |
| `AV-BLOCKED`（Windows） | ウイルス対策ソフトがマルウェアと判定し、読み取りを拒んだファイルがある。このキャンペーンのものとは限らない | 入っている扱い |
| `INSTALL-EVIDENCE` | 配布元からスキルを入れたコマンドの記録がある | 入れた可能性 |
| `REVIEW-*` | キャンペーンと似た特徴だけがある（未掲載の surge.sh、`-kit` リポジトリ、入口スクリプト名など）。`REVIEW-EXEC` は、入口スクリプトと同じ名前のファイルをスキル外で実行した記録で、普通のリポジトリの `doctor.mjs` であることが多い。`preflight.mjs` や `check-env.mjs` のようにさらにありふれた名前は、スキル外での実行を報告しない | 要確認 |
| `REVIEW-LOG` | GitHub Copilot のログ（Copilot CLI の `~/.copilot/session-state`、VS Code の `workspaceStorage/*/chatSessions` や Copilot Chat のログなど）に、入口スクリプトの実行や配布元からのインストールらしい文字列がある。ログの形式は解析していないので、実際に実行されたコマンドか、会話で触れただけかは分からない。詳細欄に、ほかのログなら何のタグに当たるか（`EXEC-EVIDENCE` など）を書いている | 要確認 |
| `SKIP-SELF` | このスキル自身（IOC を含むため除外） | 問題なし |
| `SCAN-INCOMPLETE` | 権限などで読めなかった | 再確認 |

### 5. 利用者に報告する

次の形でまとめる。

1. **結論を 1 行で**: 「一致なし」「入っていたが実行の記録なし」「実行の記録あり」「感染の痕跡あり（Windows）」「要確認のみ」「点検できていない（IOC 一覧を読めなかった、または読めなかった場所がある）」のどれか。
2. **見つかったものの表**: スキル名、パス、タグ、配布元。
3. **次の対応**: 下の「結果ごとの対応」から該当するものだけを書く。

「一致なし」でも、安全が保証されたわけではないことを添える。特に、実行の記録がないことは実行されていないことを意味しない。Claude Code は標準で 30 日より古い会話ログを消す（`cleanupPeriodDays`）ので、それより前の実行は記録に残っていない。見ていない範囲は「点検の範囲外」に書いてある。`NOTE:` で始まる行（管理者権限がなくて読めなかった場所、点検していない WSL、読めなかった Copilot のログ）と、`Copilot:` の行（読んだ Copilot のログの数）も報告に含める。

## 結果ごとの対応

### 感染、または Windows / WSL で実行済み（`PAYLOAD-*`、または Windows / WSL での `EXEC-EVIDENCE`・実行後のハッシュ）

情報が盗まれた前提で扱う。`PAYLOAD-*` がなくても、実行の記録があれば同じ扱いにする。

1. 端末をネットワークから切り離す（Wi-Fi を切る、LAN ケーブルを抜く）。電源は切らず、ファイルも削除しない。調査に使う痕跡が消えるため。
2. **別の端末から**セキュリティ担当に、スクリプトの出力を添えてすぐ報告する。以降はセキュリティ担当の指示に従う。
3. パスワードの変更、セッションの全ログアウト、API トークンの失効も別の端末で行う。盗まれた Cookie はパスワードを変えても使えるので、ログアウトまで必要。記事は Windows の再インストールも勧めている。

### 実行済み（Mac での `EXEC-EVIDENCE` または実行後のハッシュ）

1. セキュリティ担当に、スクリプトの出力をそのまま添えて報告するよう利用者に伝える。実行日時はログの行に付いている。
2. その端末で Windows の仮想マシンやディスクを Node から見える形でマウントしていたかを確かめる（Parallels、VMware、Windows ディスクをマウントした Docker など）。見える形だった場合、記事は情報が盗まれた前提で扱うよう勧めている。ブラウザに保存したパスワードの変更、各種セッションと API トークンの失効、暗号資産ウォレットの移し替えが該当する。
3. スキルの削除は次の「入っている」と同じ手順で行う。

### 入っている（`HASH-MATCH` / `PATH-MATCH` / `PATTERN-MATCH` / `SOURCE-MATCH` / `AV-BLOCKED`）

Windows / WSL では、削除する前にセキュリティ担当へ報告し、指示を待つ。Mac では次の順に進める。

1. 該当スキルのディレクトリを利用者に示し、削除してよいか確認を取る。グローバルに入れたスキルなら `npx skills remove <スキル名> -g --agent '*'` で全エージェントから消える。ロックファイルに記録がないスキルは CLI が消さずにスキップするので、そのときはディレクトリを直接消す。同じスキルが複数のエージェント（`~/.claude/skills`、`~/.agents/skills`、`~/.cursor/skills` など）に入っていることがあるので、出力に出たパスはすべて消す。
2. 削除後にスクリプトをもう一度流して、一致が消えたことを確かめる。
3. 実行の記録がなくても、セキュリティ担当には共有する。Cursor など、このスクリプトが実行ログを読めないエージェントで使っていた可能性があるため。

### 要確認（`REVIEW-*` のみ）

該当ファイルを開き、内容を利用者と一緒に見る。次のどれかに当てはまれば「入っている」と同じ扱いにする。

- `SKILL.md` が、インストール直後にスクリプトを実行するよう指示している
- スキル同梱の `node_modules/` に、`package.json` で宣言していないパッケージがある
- `inflateRawSync(Buffer.from(...,'base64'))` の結果を `runInThisContext` に渡している

自分の組織や有名 OSS の正規スキルだと分かれば問題なし。

`REVIEW-LOG` は、該当行（ファイル名と行番号が出ている）を開いて、Copilot が実際にそのコマンドを実行したかを確かめる。実行していれば、詳細欄に書かれたタグ（`EXEC-EVIDENCE` / `INSTALL-EVIDENCE`）と同じ扱いにする。会話や資料の中で触れただけなら問題なし。判断できなければセキュリティ担当に相談する。

### 読めなかった（`SCAN-INCOMPLETE`）

Mac では、ターミナルに「フルディスクアクセス」がないと読めない場所がある。Windows では、ほかのアプリが使用中のファイルや、アクセス権のないフォルダが出ることがある。権限を付けて再実行するか、読めなかったパスを報告に含める。

## 点検の範囲外

- 通信の記録（DNS・プロキシ・EDR のログ）。キャンペーンの通信先は記事の IOC 表を参照。
- Cursor・Windsurf など IDE 系エージェントのチャットログ。スキルの置き場所とロックファイルは見ている。
- GitHub Copilot のログの中身の解析。形式が公開されていないため、コマンドらしい文字列を探すだけで、見つかっても `REVIEW-LOG`（要確認）にとどめる。VS Code の設定でスキルの置き場所を追加している場合、その場所も見ていない。
- Claude Desktop / Cowork に入れたスキル。
- 消えた会話ログ。Claude Code は標準で 30 日より古いログを消す。
- Windows のほかのユーザーアカウント、`%LOCALAPPDATA%` 以外に置かれた実行ファイル、Defender の検出履歴。
- 仮想マシンの中、リモートの開発環境、クラウド上のエージェントセッション。
- 記事の公開後に作られた配布元。未知の surge.sh ホストと `-kit` リポジトリは `REVIEW-*` として拾う。

## IOC の更新

- JFrog の CSV は手順 2 で毎回最新を取得する。このリポジトリには入れない（JFrog のサイト利用条件が、書面の許可なく内容を複製・再配布することを認めていないため）。
- 新しいハッシュや文字列は、`check_agent_skills_mac.py` 冒頭の `HASHES` / `STRONG` に足す。`check_agent_skills_windows.py` はここを読み込むが、`check_agent_skills_windows.ps1` は同じ一覧を自分で持っているので、両方に足す。実行ファイルの名前とハッシュは `check_agent_skills_windows.py` の `PAYLOAD_*` と `.ps1` の `$Payload*` にある。
- CSV を `iocs/` 以外に置いた場合は、`.py` に `--jfrog-csv <CSV>` で渡せる（2 本なら 2 回指定）。

## 出典

- JFrog Security Research の記事（キャンペーンの解説と IOC）: https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/
- JFrog の IOC 一覧（CSV、手順 2 で取得する）
  - surge.sh の配布元: https://research.jfrog.com/leaderboardcoup-skills-sh-campaign-windows-infostealer-campaign-skills.csv
  - GitHub の `-kit` リポジトリ: https://research.jfrog.com/leaderboardcoup-skills-sh-campaign-github-kit-skills.csv
- Vercel のセキュリティ告知: https://vercel.com/kb/bulletin/security-bulletin-malicious-agent-skills-listed-on-skills-sh

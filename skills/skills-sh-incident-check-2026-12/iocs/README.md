# iocs/

ここには、点検の前に JFrog が公開している IOC 一覧（CSV 2 本）を保存します。このリポジトリには CSV を入れていません。

| 保存するファイル名 | 取得元 |
|---|---|
| `campaign-skills.csv` | https://research.jfrog.com/leaderboardcoup-skills-sh-campaign-windows-infostealer-campaign-skills.csv |
| `github-kit-skills.csv` | https://research.jfrog.com/leaderboardcoup-skills-sh-campaign-github-kit-skills.csv |

取得コマンドは `../SKILL.md` の「2. JFrog の IOC 一覧を取得する」にあります。エージェントにこのスキルを使わせると、点検の前に取得します。CSV がない、または読めないときは、点検結果が `RESULT: INCOMPLETE`（点検できていない）になります。

The JFrog IOC CSVs are not redistributed here. Download them from the URLs above into this directory before running the scripts.

# artex-tracker (folder `artex/`)

Collects public feeds of exposed ARTEX instances and keeps ready-to-use lists
for detection. Runs every 6 hours on GitHub Actions.

An exposed ARTEX instance does not mean an attacker. The tool was released as a
pentest framework, so these lists also catch red teams, researchers and victims
who installed it without locking it down. A match means "contact with an ARTEX
instance", not "compromise".

## Sources

| Source | Content | Config |
|---|---|---|
| ThreatBook `Feeds/ARTEX.txt` | IP:port | none |
| Maltrail `malicious/artexai.txt` | IP:port and domains | none |
| ScanMalware (ARTEX hunt) | IPs/domains from the Atom feed | secret `SCANMALWARE_FEED` (feed.atom URL) |
| FOFA (`icon_hash="-576220750"`) | IP:port, hosts | secrets `FOFA_KEY`, `FOFA_EMAIL` |





## Output (`artex/data/`)

- `ips.txt` unique active IPs
- `ipport.txt` active IP:port pairs
- `domains.txt` active domains
- `master.csv` full history: type, indicator, sources, first_seen, last_seen, cdn

"Active" means seen in the last 14 days (`ACTIVE_DAYS`). `last_seen` is only
rewritten every 7 days (`REFRESH_DAYS`) so the daily commit does not touch
thousands of lines. An indicator that disappears from the sources can therefore
stay active for 7 to 14 days.

IPs in Cloudflare ranges stay in `master.csv` with `cdn=1` and are left out of
the lists, because they are anycast addresses shared by many sites.





## ARTEX + CyberStrikeAI overlap

`overlap.py` runs after the collector and lists hosts seen running both
frameworks. Idea from a Hunt.io post (28 Dec 2026).

| Side | Sources |
|---|---|
| ARTEX | active IPs from this tracker, ThreatDefence `consoles.csv` |
| CyberStrikeAI | Maltrail `malicious/cyberstrikeai.txt`, ThreatDefence `consoles.csv` |
| Both (optional) | Shodan `/shodan/host/count` with the `ip` facet, secret `SHODAN_API_KEY`. Uses no query credits |

Output:

- `artex_cyberstrikeai_all.csv` every IP from both frameworks in one file, one
  row per IP. `framework` is `artex`, `cyberstrikeai` or `both`. Current state,
  no history. Cloudflare IPs left out, known honeypots marked
- `overlap_cyberstrikeai.csv` hosts with both, full history with sources, ports and checks
- `overlap_cyberstrikeai_ips.txt` active IPs, known honeypots removed

Columns worth knowing:

- `corroboration`: `high` = 2+ sources on each side, `medium` = 2+ on one side,
  `low` = one source each. Sources may copy from each other.
- `both_ports_open`: `yes` = InternetDB lists two different open ports, one known
  for each framework. It checks ports, not what runs on them. `no` can also mean
  the console moved to another port.

Maltrail trails are cumulative, so the two consoles may have been on the IP at
different times, under different owners. Use this list for hunting and
enrichment, not for blocking.

## Limitations

- The ThreatBook and Maltrail parsers were tested against the real format
  (Maltrail) and a sample (ThreatBook). The ScanMalware parser extracts IPs and
  domains from all text in the Atom feed without knowing the exact format, and
  the FOFA one follows the API documentation without having been run. Check
  both on the first run.
- The feeds come from third parties. Keep the attribution (Maltrail is MIT) and
  do not republish them as your own feed without checking ThreatBook's terms.


<p align="center">
  <img src="docs/banner.png" alt="HIRDMAN, dark web breach intelligence" width="720">
</p>

<h1 align="center">Hirdman Radar for Burp Suite</h1>

<p align="center">
  <img alt="Version 0.4.0" src="https://img.shields.io/badge/version-0.4.0-0a7ea4?labelColor=0d1b2a">
  <img alt="Burp Suite 2026.7+" src="https://img.shields.io/badge/Burp_Suite-2026.7%2B-0a7ea4?labelColor=0d1b2a">
  <img alt="Java 21" src="https://img.shields.io/badge/Java-21-0a7ea4?labelColor=0d1b2a">
  <img alt="API key: not needed" src="https://img.shields.io/badge/API_key-not_needed-0a7ea4?labelColor=0d1b2a">
  <a href="LICENSE"><img alt="License: PolyForm Shield 1.0.0" src="https://img.shields.io/badge/license-PolyForm_Shield_1.0.0-0a7ea4?labelColor=0d1b2a"></a>
</p>

<p align="center"><b>English</b> · <a href="README.ru.md">Русский</a></p>

Hirdman Radar finds the subdomains of a target and shows, for each host, how
many leaked records mention it: infostealer logs, work email addresses and
credentials from breaches, and records in breached databases. The counts and a
risk level appear in Burp, next to the traffic you are already testing.

The plugin is made by the [HIRDMAN](https://hirdman.pro) team. The numbers come
from the leak database behind hirdman.pro. The plugin is free and needs no
account or API key. In Burp's extension list it is called
*Hirdman Radar: Subdomain Leak Check*.

## How it works

1. Type a domain on the *Hirdman Radar* tab and click *Find and check*, or
   select a request in Proxy and choose
   *Find subdomains and check for leaks* from the context menu.
2. The server finds the subdomains, drops the infrastructure ones and checks
   the most important ones against the leak database.
3. The table fills in as the check runs. Hosts with findings get Burp issues,
   and login pages are marked from the traffic Burp has already seen.
4. The line under a finished check offers up to three next steps as links, with
   no pop-ups. "Show" turns on the *Login page + leaks* filter. "Check the N most
   important" queues the check, with the usual question when there are more
   than 50 hosts. "Find again with Rescan" only shows the domain and ticks
   *Rescan*; it sends nothing, and you start the search with the usual button. A
   Private project still blocks sending.

If the domain was scanned in the last 7 days, *Show saved scan* next to
*Find and check* shows the server's last saved scan in seconds. Nothing is
checked and no hosts of the hourly limit are used. The line above the Jobs strip
says "Saved scan from <date>, nothing was checked now" and offers *Fresh
check*. The plugin never presses that button for you, and a Private project
blocks it.

![The Hirdman Radar tab after a domain check: risk, scope and four counts for each subdomain](docs/screenshot-results.png)

![A Hirdman Radar issue in Target, Site map: the number of infostealer log records and a link to the full scan](docs/screenshot-issue.png)

The screenshots hide the name of the checked domain.

## Subdomain discovery

The search runs on the HIRDMAN server, and Burp gets the finished list.

1. The server queries four different sources in parallel, Certificate
   Transparency logs among them, then merges the lists and removes duplicates.
2. It drops infrastructure names such as mx, smtp, pop, imap, numbered mail
   hosts (mail2), ns, dns, www, proxy, sip and voip, and monitoring hosts
   (grafana, zabbix, nagios, prometheus).
3. It sorts the remaining subdomains by importance. Mail, remote access and
   sign-in come first (mail, owa, vpn, sso, adfs, citrix), then internal
   systems (admin, gitlab, jira, confluence, crm, jenkins), then APIs
   and test environments (api, dev, test, staging, uat). Trailing digits and
   hyphenated parts of a name do not change the order: vpn2 counts as vpn, and
   sso-msk as sso.
4. A domain scan checks up to 400 of the most important subdomains. The rest go
   into the table as *Not checked yet*. A line under the table counts them, and
   the *Check them* button sends them as a separate host check.

## What you see for each host

| Column | What it shows |
|---|---|
| *Start here* | Where to start, P1 first, then P2 to P4. The score comes from what the row already holds: a login page seen in Burp (a VPN, sign-on or remote access page or a single sign-on redirect 3 points, another known product such as WordPress, GitLab, Jira, Confluence, Jenkins or Zimbra 2, HTTP auth 2, a password form 1), Infostealer 3, Work 2, Host logins 1, a breach in the last 12 months 1 and the server's top importance (remote access) 2. P1 is 7 points or more, P2 4 to 6, P3 1 to 3. The table opens in this order, hosts in scope first, then by risk and name. The reasons are in the tooltip. The score is worked out in the table and the CSV export only, never saved or sent |
| *Type* | How important the server finds the subdomain: Remote access, Business systems, API/dev or Other. Empty when the server does not say |
| *Risk* | The highest level among the host's findings |
| *Scope* | Whether the host is in Burp's target scope |
| *Infostealer* | Infostealer log records that mention the host: malware took saved logins, cookies or an email address at the host from an infected device |
| *Work* | Breach records with work email addresses |
| *Host logins* | Breach records with credentials for a site on this host, whoever they belong to. For a public service these are its users |
| *DB records* | Records in breached databases that mention the host together with an email or URL. For a domain's root row read from a domain scan, the number covers the whole domain with all its subdomains, while a check of a host counts the host alone. Such a row is marked |
| *Change* | How the counts moved since the host's previous check, for example `Infostealer +12`; *new* for a first check that found leaks. The tooltip shows the previous counts |
| *Latest breach* | The newest known breach date among the 10 largest sources. Infostealer logs, database records and some sources have no date, so newer breaches are possible. The cell gets a soft background when the date is within the chosen period (12 months by default) |
| *Login page* | A login page seen in Burp's traffic |
| *Burp issues* | Burp Professional only: issues of Medium severity or higher that Burp holds for the host, not counting this plugin's own. Worked out in memory, never saved or exported |
| *Traffic* | *yes* when Burp has traffic for the host, *no* when its site map holds none, blank until Burp was asked. Worked out in memory, never saved or exported |
| *Triage* | Your own status for the host, as in Burp's Organizer: *New*, *In progress*, *Done*, *Ignored* or *Reported*, with a note of up to 500 characters (the tooltip). Press F2 on the cell or use *Triage and note...* in the row menu. Saved in the project and in the JSON export, never sent anywhere |
| *Status* | The state of the check; the tooltip shows when it last ran. Names found in responses are marked "seen in responses" |

A domain card above the table sums up the last scan of the domain in one line:
emails and URLs in breached databases with the risk, and how many subdomains
were found and checked. The text above the table also shows a trend such as
"Infostealer 4 → 9 → 12" and the 10 largest breach sources of the domain with
their dates, how many hosts name each and the sum of their records. One record
may count for several hosts, so the sums do not add up. The project keeps the
totals of the last 20 finished checks of a domain, numbers and dates only.

A panel under the table, which you can drag or fold away, has a *Details* tab
with the selected host as plain text you can copy: the counts, the breach
sources with their dates, the previous check, the server's detail and
remediation of each finding and your triage note. The server's texts are shown
as text, never as HTML. A *Login page* tab shows the request and response that
Burp already stores for the host's login page, in Burp's own read-only editors,
with *password* searched in the response. It works in Professional and
Community, sends nothing to any host and looks the page up in the background 300
ms after you stop on a row and only while that tab is open. Answers, including "not found", are kept for 200 hosts, and *Look again* asks Burp once more.

*All domains*, the first entry of the domain list, opens a table with one row per
domain: hosts, hosts with leaks, hosts at High risk, Infostealer records, hosts
not checked, the date of the last check and the domain risk. Domains with the
most High hosts come first, and a double click opens the domain. It is not a
domain of the project and is never saved.

## What the plugin adds to Burp

| Where | What it does |
|---|---|
| *Hirdman Radar* tab | A field for the domain (a URL works too) and the *Find subdomains*, *Find and check* and *Show saved scan* buttons. Jobs run in the background; checks you start yourself go ahead of checks of new hosts seen in traffic, and finding subdomains does not wait behind a long check. A waiting job says which job it waits for. While Burp's task execution is paused on the Dashboard, automatic checks of hosts seen in traffic wait and the tab says so; checks you start yourself are not affected. Text columns sort by plain character order, so upper case sorts before lower case |
| *Show* filters | *With leaks*, *Login page + leaks*, *New since last check*, *Not checked yet*, *Check failed*, *In scope*, *Leaks, no traffic yet*, *Leaks + Burp findings* (Professional), *Not triaged*, *Breach in last 6 / 12 / 24 months* and *Checked more than 7 days ago*. *Check again* beside the last one sends those hosts for a fresh check, with the same question as the other large checks |
| Search | The *Search* field above the table (Ctrl+F, Cmd+F on macOS, on this tab only) narrows the rows together with *Show*. Plain text matches part of the host name; words separated by spaces must all match: `host:vpn`, `stealer>0`, `work>=10` (also `>`, `<`, `<=`, `=`), `scope:in`, `scope:out`, `login:any`, `status:failed`, `type:remote`, `breach>=2025`. Case does not matter. A text that does not parse turns the field red, the tooltip says why, and no rows are narrowed |
| Checks | *Check the N most important* next to *Check them* (and in the row menu) sends the subdomains not checked yet in the server's order, VPN, single sign-on and mail before blog and CDN hosts, as many as your address can check this hour |
| Context menu | In Target, Proxy, Repeater and Logger: find the subdomains of the selected host's parent domains, or check the selected hosts. Right-click on issues in Target > Issues or the Dashboard (Professional): check the issues' hosts, *Send login page to Organizer* and *Show in Hirdman Radar tab*; it works on scanner findings too |
| *Hirdman Radar* menu in Burp's menu bar | *Show Hirdman Radar tab*, *Check in-scope hosts...*, *Import JSON...*, *Settings...* and a *Private project* tick, which is the same switch as the box at the bottom of the tab |
| Hotkeys | Where Burp offers hotkeys, at least in a message editor, and always in Burp's command palette (Ctrl+K) and the context menu: *Check selected hosts for leaks* (Ctrl+Alt+Shift+R), *Show in Hirdman Radar tab* (Ctrl+Alt+Shift+T) and *Find and check domain of selected host* (Ctrl+Alt+Shift+Y). They ask the same question before more than 50 hosts and send nothing in a Private project. A combination Burp cannot register is logged once in the extension's Output tab, and the command stays in the context menu and the palette; Burp 2026.9 and later can change it in the hotkey settings |
| Issues | Hosts with leaks get issues at `https://<host>/`, one per kind of finding, with *Tentative* confidence, because no analyst has verified the numbers. In Professional, the "Login page on a host with leaked records" issue carries the request and response Burp already stored for that page, so it can go straight to Repeater. Issues are created in batches, and ones you deleted in Burp as false do not come back after a scope change |
| Message editor | Requests to a host from the plugin's table get a read-only *Hirdman Radar* tab with that host's counts |
| *Check in-scope hosts* | Sends the in-scope hosts from the site map for a check, after you confirm |
| Site map | Discovered subdomains that are in scope appear there as unrequested items (you can turn this off in the settings). A host already checked with High (red) or Medium (orange) risk gets the same note and colour as in Proxy history, for example "Hirdman Radar: High risk, 12 infostealer records"; items already in the site map are never changed. You can add any selected rows by hand |
| Proxy history | With *Highlight hosts with leaks in Proxy history* on (off by default), items a host already had when it was checked get the colour and note too, within about 30 seconds. A colour you set yourself stays, and the note is added once after your own |
| Login pages | A form with a password field, HTTP authentication and known paths (FortiGate, Cisco, Ivanti and GlobalProtect VPN gateways, Citrix Gateway, SonicWall, Check Point, plus Outlook on the web, AD FS, Keycloak, GitLab, Jira, Confluence, Jenkins, Sophos, VMware Horizon and Zimbra) and redirects to Microsoft Entra ID, Okta or Google sign-in are marked from responses Burp has already received. The plugin itself never contacts the hosts. Responses of Burp AI are not searched |
| *Send login page to Organizer* | Sends the item Burp stored for a login page to Organizer with a note of the host's counts. It looks into Organizer first and skips a page that is already there with the radar's note; the event log says how many were there and their status |
| *Send login page to Repeater* | In the row menu. Opens the stored request of a login page in a Repeater tab named "Radar: <host>" (up to 10 tabs at a time). When Burp has none, Repeater gets a new GET request for the host and the login path. Nothing is sent until you click Send in Repeater, and it also works in a Private project |
| Export, tables | *Export*: JSON and CSV. Four columns, `type`, `triage`, `start_here` and `login_kind`, are added at the end of the CSV; the old columns and their order are unchanged. *Copy as CSV* in the row menu keeps its own columns. The Markdown summary for your report names the dates of the checks and how many hosts were last checked more than 7 days ago |
| Export, target lists | *Targets...* writes `hosts.txt`, `urls.txt` and `login-pages.txt` from the rows shown, for your own tools such as nuclei or httpx. *Copy as URLs* in the row menu copies the same URLs. *JSON Lines...* writes one flat object per host for a log store, counts only. The plugin contacts none of these hosts |
| Export, reports | *Burp report (HTML)...* (Professional only) writes Burp's own report of the "Hirdman Radar: ..." issues of the domain on screen. *Copy for report* in the row menu copies one Markdown block per host: the counts, risk, findings, breach sources with dates, the login page seen, the check date in UTC and the line "Counts only, records not verified". Text from the server is escaped there, and the triage note and status are never part of the block. *Copy diagnostics* is described below |
| Export, *All domains* | Targets, JSON Lines, the row exports and the filter are off while *All domains* is shown |
| Triage | The status and the note are saved in the project with the host's row, are in the JSON export and survive a new check; *Remove from results* removes them with the row. They are never sent to the server or put in issues, Organizer, Repeater or the Proxy note. *Set triage status* sets one status on every selected row, and a note is edited for one row at a time. An import does not take the triage of a file in |
| Diagnostics | *Open settings* opens Burp's settings window on the Hirdman Radar panel. *Copy diagnostics* (Export menu, or right-click the version in the footer) copies a block for problem reports: versions, the Burp edition, where the plugin came from, the on/off state of the settings and the numbers of rows and jobs. It holds no domains, hosts, Server URL, file paths or keys, and nothing is sent |
| Two copies | When a second copy of the plugin is loaded in the project, for example a jar from GitHub next to the BApp Store version, the copy loaded second says so at the top of its tab and in the event log. It runs no traffic checks and creates no automatic issues, so the hourly limit is not spent twice. Unloading one is up to you |
| Burp project | Results (numbers only, and your own triage status and note) are saved in the project and stay visible after a restart, offline too. A large project opens in the background while the tab says "Loading saved results..."; checks asked for meanwhile wait in the Jobs list. If the saved results cannot be loaded, the tab says so and they stay in the project untouched. While a check runs, a domain is saved at most every 5 minutes or after 200 changes to it, so if Burp crashes during a long check, up to the last 5 minutes of its results can be lost. A finished check and unloading the extension save everything at once. When Burp does not accept a save (a read-only project, a full disk), the tab says "Results are not being saved to the project" next to the server line until saving works again |

## What leaves Burp

- Only the domain and host names you choose, and only to one server: the
  *Server URL* in *Settings > Extensions > Hirdman Radar*
  (default `https://scan.hirdman.pro`). Requests go through Burp's HTTP stack
  and its upstream proxy settings.
- Requests, responses, cookies and paths from your project stay in Burp. The
  plugin sends no requests to target hosts and never changes the scope on its
  own.
- What comes back is numbers only, with no accounts, passwords, raw records or
  dumps.
- Triage, notes, login pages seen in traffic, *Start here* scores and the
  *Burp issues* counts never go to the server. Exports and *Copy diagnostics*
  send nothing either, and *Send login page to Repeater* sends nothing until you
  click Send.
- Burp AT. A radar issue can be sent to Burp AT ("Explore issue in Burp AT" on
  the Advisory tab), and then the issue's text, with the host, the counts and
  the names of the breaches, goes to PortSwigger. Burp does this, not the
  plugin, and *Private project* does not block it: Burp's AI settings decide.
- New in-scope hosts from your traffic are checked only if you turn that on in
  the settings. It is off by default.
- If the project's host names must not leave Burp, tick *Private project* at the
  bottom of the Hirdman Radar tab. The plugin then sends nothing for that
  project, and a running job stops before its next request.
- Because the plugin's requests go through Burp's HTTP stack, session handling
  rules whose tool scope includes *Extensions* apply to them, and so do platform
  authentication entries for all hosts. If such rules add cookies, tokens or
  other credentials, the plugin stops the job and asks you to exclude the server
  host from them. Other added headers are noted in the extension's output. Such a
  request is dropped before it leaves Burp, not sent once.
- After each finished job the plugin asks the server for the limits once more
  (never in a Private project), and once an hour while Burp runs. After a domain
  scan it asks once for the subdomain list, so the *Type* column is filled. None
  of this spends the hourly limit.

If the server answers about hosts the job did not ask about, the plugin ignores
those answers.

## Offline and air-gapped use

1. On a machine with internet access, check the domain and save the results
   with *Export > JSON...*.
2. Copy the file to the closed machine and open it there with
   *Export > Import JSON...* in the Hirdman Radar tab.
3. Tick *Private project* on that machine.

The import sends nothing. It opens exports of 0.1.0, 0.2.0 and of this version. A file
from a newer version opens too: fields and rows this version does not know are
skipped and listed in the import message. A file that lists a host twice, or has
a check time more than 5 minutes ahead of the clock, is refused. The triage of a
file is not taken in. Imported rows join the project's own: for each host
the newer check wins. After that the plugin sends nothing until you start a
check, and with *Private project* ticked it sends nothing at all. The same file
lets a team share results without checking the hosts again.

## What the server keeps

- A domain scan is saved on the server for 90 days, together with the time and
  the address it came from.
- Anyone who scans the same domain within 30 minutes gets that saved scan
  instead of a new one. The site shows the counts and dates of a domain's past
  scans to anyone who looks the domain up, without saying who ran them.
- A host check result is kept for 24 hours and shared: a check of the same
  host from anyone in that time gets the saved result and does not count
  against the hourly limit.
- The server log records each request with the client address.
- Questions about stored data: info@hirdman.pro.

## Acceptable use

Use the plugin only for testing you are authorised to do. Report misuse to
info@hirdman.pro.

## Limits

Free use allows up to 50 hosts per check and 300 hosts per hour from your
address. Every host a check or a domain scan sends for checking counts against
the hourly limit; results the server already has from a recent scan or check
are free. A domain can be rescanned once an hour. When the limit runs out in
the middle of a domain scan, the remaining hosts are listed as *Not checked
yet*. The tab shows the server's current limits, and before a large check it
says how long the check will take. The line under the table shows what is left of the
hourly limit, for example "Free limits: 50 per check, 300 per hour; 240 left now,
+5 a minute", when the server sends it. A check that hits the hourly limit says
when it continues ("Hourly limit reached. Continues at 14:05.") and goes on by
itself while Burp is open.

## Install

1. Download `hirdman-radar-<version>.jar` from the
   [releases page](https://github.com/grimnir/hirdman-radar-burp/releases/latest)
   or build it yourself (below). Each release lists the jar's SHA-256 and carries a signed software bill of materials (CycloneDX JSON) next to the jar.
2. In Burp: *Extensions > Installed > Add*, type *Java*, select the jar.

Requires Burp Suite 2026.7 or later (Montoya API). Hotkeys can be changed in
Burp 2026.9 and later. Issues, the *Burp issues* column, the Burp report and the
issue menu need Burp Professional; the rest works in Community too.

If you installed from a jar and want the BApp Store version, do not keep both:
the "new version" line tells you how to move without a second copy. Installed
from the BApp Store, it sends you to *Extensions > BApp Store* to update.

## Upgrading from 0.2

- Results move once. The first time a project opens with this version, the
  plugin reads the results saved by 0.2.0 (and 0.1.0) into the new format and
  removes the old copies once the new block of each domain is written. A copy of
  data it cannot read in full is kept in the project under a key of its own.
- There is no way back to 0.2.0. This version saves results under new keys and
  removes the old ones, so 0.2.0 finds no results in such a project. Going back
  to 0.2.0 is not supported.
- Renamed settings start from their defaults. These went back to the defaults
  because of their new names: "Add discovered subdomains to the site map",
  "Re-check hosts that could not be checked", "Attempts when the server is
  unavailable" and "Always rescan". Coming from 0.1.0, "Verify the server's TLS
  certificate" and "Check new in-scope hosts seen in traffic" also return to the
  defaults. Look them over in *Settings > Extensions > Hirdman Radar*. The names
  are final from now on.
- 0.2.0 cannot open the JSON export of this version: it has a `schema` field
  and codes in place of the names of statuses, risks and login pages. Exports of
  0.2.0 open here. The CSV columns are the same, with four added at the end.

## Build

Gradle runs on JDK 17 or later and downloads JDK 21 for the build itself.

```
./gradlew test jar
```

The jar appears in `build/libs/hirdman-radar-<version>.jar`. Tests run headless
against local fakes and never reach the internet.

## Settings

*Settings > Extensions > Hirdman Radar*: Server URL and TLS verification; issues
(create automatically, out-of-scope hosts, lowest severity); site map items for
discovered subdomains; checking hosts from traffic; highlighting hosts with
leaks in Proxy history (off by default, see the
[filter for those items](docs/proxy-filter.bambda.md)); one re-check of hosts that
could not be checked; the number of attempts when the server is unavailable;
*Always rescan*; *Find subdomains in responses*. Every setting has a description
in the panel.

- Turn off TLS verification only behind a proxy that re-signs HTTPS.
- Hosts from traffic are in scope only, sent in batches every 60 s, and a host
  checked in the last 24 h is skipped.
- *Always rescan* still gets a domain scanned at most once an hour.
- *Find subdomains in responses* (on by default) looks in the headers and the
  start of the text responses Burp already has for new names under the domains
  in the results table, such as sso.example.com in a redirect or a
  Content-Security-Policy. They are added as *Not checked yet* and marked "seen in
  responses" until you check them with the usual button. Nothing is sent and no
  host is contacted. The mark lasts for the session. In Professional the search
  runs as a passive scan check, *Hirdman Radar: subdomains in responses*, on the
  responses that Burp's audit tasks in the Dashboard look at. In Community it
  reads the responses of every tool except Intruder, Scanner, Sequencer, Burp AI
  and other extensions.
  Either way Burp never waits for it: the plugin reads responses on its own
  background thread, and skips some when Burp sends them faster than it reads.

## About the data

This is a partial check, about a third of a full HIRDMAN review. The plugin shows
how many records were found, and a full check names the specific accounts,
devices and sessions. More about it at [hirdman.pro](https://hirdman.pro).

## License

[PolyForm Shield 1.0.0](LICENSE). You can install, read, build and change the
plugin, including on paid engagements. You can pass copies on together with the
license text and the `Required Notice` line. You cannot use the plugin's code to
make a product that competes with it or with HIRDMAN products built on it. This
is a short summary; the full text in [LICENSE](LICENSE) is what applies.
LICENSE also gives PortSwigger permission to build the plugin and distribute it
through the BApp Store.

The jar bundles Gson under the Apache License 2.0,
see [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).

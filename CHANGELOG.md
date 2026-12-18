# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.4.0] - 2026-12-17

### Changed

- Burp no longer waits for the plugin on its response path. The login page
  check, and in Community Edition the subdomain search, read responses on the
  plugin's own background thread; Burp's thread only queues a response after a
  few map lookups. When Burp sends responses faster than they are read, the
  rest are skipped and the extension's output says so once.
- In Professional, *Find subdomains in responses* runs as a passive scan check,
  *Hirdman Radar: subdomains in responses*, once per request, so Burp's scanner
  schedules and throttles it. It looks at the responses that Burp's audit tasks
  in the Dashboard cover and reports no issues.
- Proxy history marks: a host checked again with the same note and colour gets
  no new walk of the history, since its newer items were marked as they came.
  After *Highlight hosts with leaks in Proxy history* was off, the next check
  walks again.
- Unloading also stops the response thread.

## [0.3.0] - 2026-11-29

### Added

- A *Start here* column ranks the hosts P1 to P4 from what the row already
  holds: a login page seen in Burp (a VPN, sign-on or remote access page or a
  single sign-on redirect 3 points, another known product such as WordPress,
  GitLab, Jira, Confluence, Jenkins or Zimbra 2, HTTP auth 2, a password form
  1),
  Infostealer records 3, Work 2, Host logins 1, a breach in the last 12 months
  1 and the server's top importance (remote access) 2. P1 is 7 points or more,
  P2 4 to 6, P3 1 to 3. The table starts in this order, hosts in scope first,
  then by risk and name. Hover a cell for the reasons. The score is worked out
  in the table and the CSV export only: it is not saved or sent.
- Three *Show* filters, *Breach in last 6 / 12 / 24 months*, keep the hosts
  whose latest breach is not older than that. The Latest breach cell gets a
  soft background when its date is within the chosen period (12 months when no
  such filter is chosen). A year or month date counts up to its last day. Its
  tooltip says that Infostealer records and some sources carry no date, so an
  empty date does not mean an old leak.
- A *Show* filter, *Checked more than 7 days ago*, keeps the hosts whose last
  successful check is older than a week, so the numbers of a long project can
  be seen at a glance. *Check again* appears beside it and sends those hosts
  again, with the same question as the other large checks (hosts left this
  hour) and the same refusal in a Private project.
- A *Search* field above the results table (Ctrl+F, Cmd+F on macOS, on this
  tab only) narrows the rows together with *Show*. Plain text matches part of
  the host name. Words separated by spaces must all match: `host:vpn`,
  `stealer>0`, `work>=10` (also `>`, `<`, `<=`, `=`), `scope:in`, `scope:out`,
  `login:any`, `status:failed`, `type:remote`, `breach>=2025` (the year of the
  latest breach). Case does not matter. A text that does not parse turns the
  field red, says why in its tooltip and narrows nothing. *Show in Hirdman
  Radar tab* clears a search that hides the hosts it shows, and the "N with
  login pages: show" link clears the search before it sets its filter.
- The Markdown summary names the dates of the checks it covers and how many
  hosts were last checked more than 7 days ago.
- *Show saved scan* next to *Find and check* shows the server's last
  saved scan of the domain, up to 7 days old, in seconds. Nothing is checked
  and no hosts of the hourly limit are used. The line above the Jobs strip
  says "Saved scan from <date>, nothing was checked now" and offers *Fresh
  check*; when the server has no saved scan it says so and offers *Find and
  check*. The button is never pressed for you, and a Private project blocks it
  like every other request.
- A domain card above the results table sums up the last scan of the domain in
  one line: emails and URLs in breached databases with the risk, and how many
  subdomains were found and checked. Parts the server does not send are left
  out. The card is saved in the project and in the JSON export.
- A Type column shows how important the server finds a subdomain: Remote
  access, Business systems, API/dev or Other. It is empty when the server does not say.
  The priority is saved in the project and in the JSON export.
- *Check the N most important* next to *Check them* (and in the row menu) sends
  the subdomains that are not checked yet in the server's order, VPN, single
  sign-on and mail before blog and CDN hosts, as many as your address can check
  this hour.

- An *Open settings* link opens Burp's settings window on the Hirdman Radar
  panel. It sits next to the notice about traffic checks, the hint about
  out-of-scope hosts, a server line or job that points to the settings (TLS
  problems, an invalid Server URL), and in the footer by the version. The
  texts still name the path Settings > Extensions > Hirdman Radar.
- *Copy diagnostics* (Export menu, or right-click the version in the footer)
  copies a block for problem reports: plugin, Burp version and build, edition,
  BApp Store or jar, Java and OS, whether the server is the default or a custom
  one, the on/off state of the settings, and the numbers of rows and jobs. It
  holds no domains, hosts, Server URL, file paths, user names or keys, and
  nothing is sent.
- When a second copy of Hirdman Radar is loaded in the same project, for
  example a jar from GitHub next to the BApp Store version, the copy loaded
  second says so at the top of its tab and in the event log: "Another copy of
  Hirdman Radar is loaded (hirdman-radar-0.3.0.jar). Unload one in
  Extensions > Installed." The file is named when the other copy is 0.3 or
  later. That copy runs no traffic checks and creates no automatic issues, so
  the hourly limit is not spent twice; everything else works, and nothing is
  unloaded for you.
- Right-click on issues in Target > Issues or the Dashboard (Professional):
  Extensions > Hirdman Radar offers the leak check of the issues' hosts
  (*Check again* when all of them are checked already), *Send login page to
  Organizer* when a host has a login page found, and *Show in Hirdman Radar
  tab*. This works on the radar's own issues and on scanner findings alike,
  with the same question before more than 50 hosts and the same Private
  project rule as the other menus.
- A Hirdman Radar menu in Burp's menu bar: *Show Hirdman Radar tab*, *Check
  in-scope hosts...*, *Import JSON...*, *Settings...* and a *Private project*
  tick. The tick and the box at the bottom of the tab are the same switch:
  either one moves the other, and it is kept in the project as before.
- Hotkeys that work where Burp offers them, at least in a message editor, and
  that are always in Burp's command palette (Ctrl+K) and the context menu: *Hirdman Radar: Check selected hosts for leaks*
  (Ctrl+Alt+Shift+R), *Hirdman Radar: Show in Hirdman Radar tab*
  (Ctrl+Alt+Shift+T) and *Hirdman Radar: Find and check domain of selected
  host* (Ctrl+Alt+Shift+Y, the domain of the first selected host). They ask
  the same question before more than 50 hosts and send nothing in a Private
  project. A combination Burp cannot register is logged once in the
  extension's Output tab, and the command stays in the context menu and the
  palette; Burp 2026.9
  and later can change it in Settings > User interface > Hotkeys.
- More login pages are known from Burp's traffic: GitLab (/users/sign_in), Jira
  (/login.jsp), Confluence (/login.action), SonicWall SSL VPN (/cgi-bin/welcome),
  Sophos (/userportal/), Check Point (/sslvpn/login/), VMware Horizon
  (/portal/webclient/) and Zimbra (/zimbra/). Jenkins is told from other /login
  pages by the X-Jenkins response header, not by the path. The labels are saved
  in the project and in the JSON export.
- A response that redirects to Microsoft Entra ID, Okta or Google marks the host
  with a federated login page: "Microsoft Entra ID sign-in", "Okta sign-in" or
  "Google sign-in". Only the host's own first path segment is kept, never the
  provider's address, and the Login page issue says the sign-in is federated.
- *Send login page to Organizer* looks into Organizer first, in one call, and
  skips a page that is already there with the radar's note. The event log line
  says how many were in Organizer already and their status, for example
  "1 was in Organizer already (Done)".
- *Send login page to Repeater* in the row menu opens the stored request of a
  login page in a Repeater tab named "Radar: host" (up to 10 tabs at a time).
  When Burp has none, Repeater gets a new GET request for the host and the
  login path. Nothing is sent until you click Send in Repeater, and it also
  works in a Private project.
- In Burp Professional, the "Login page on a host with leaked records" issue
  now shows the request and response Burp already stored for that login page,
  so it can be sent to Repeater straight from the issue. Hosts without a stored
  page get the issue as before, and issues created earlier are not changed
  (delete them and use *Create issues for selected hosts* to get the evidence).
  Nothing is sent to the host.
- With *Highlight hosts with leaks in Proxy history* on, items a host already
  had in Proxy history when it was checked now get the same colour and note
  (within about 30 seconds, in one pass over the history for all hosts checked
  meanwhile). A colour you set yourself stays and the note is added once, after
  your own notes. Hosts checked while the setting is off are not marked.
- Subdomains the plugin adds to Target > Site map now carry a note and a colour
  when they are already checked with High (red) or Medium (orange) risk: the
  same note as in Proxy history, for example "Hirdman Radar: High risk, 12
  infostealer records". Hosts not checked yet go in as before, and items that
  are already in the site map are never changed.
- A *Burp issues* column (Burp Professional only) counts the issues of Medium
  severity or higher that Burp holds for each host, not counting this plugin's
  own, and the *Leaks + Burp findings* filter keeps the hosts that have both.
  The counts are read once per shown domain, in one pass over Burp's issues,
  and then follow new scanner findings. They are kept in memory only: nothing
  is saved or exported. Community Edition does not show the column.
- A *Traffic* column says whether Burp has traffic for a host, and the *Leaks,
  no traffic yet* filter lists hosts with leaks that you have not touched yet.
  After the saved results load, the plugin looks hosts with leaks up in the
  site map one at a time, with a pause between them, and then marks a host when
  a request for it passes Burp. Nothing is sent to any host, and the flag is
  neither saved nor exported.
- A *Triage* column gives each host a status as in Burp's Organizer (*New*,
  *In progress*, *Done*, *Ignored*, *Reported*) and a note of up to 500
  characters. Press F2 on the Triage cell, or use *Triage and note...* in the
  row menu, to change both. *Set triage status* in the row menu sets one status
  on every selected row and keeps their notes; a note is edited for one row at
  a time. The *Not triaged* filter keeps the hosts that are still *New*. The
  status and the note are saved in the project with the host's row at once,
  also while a job runs, are in the JSON export, and survive a new check of the
  host; *Remove from results* removes them with the row. They are never sent to
  the server and never put in issues, Organizer, Repeater or the Proxy note. An
  import does not take the triage of a file in.
- *All domains*, the first entry of the domain list, opens a table with one row
  per domain: hosts, hosts with leaks, hosts at High risk, Infostealer records,
  hosts not checked, the date of the last check and the domain risk from the
  scan card. Domains with the most High hosts come first. A double click or
  Enter opens the domain. The filter, search and the row exports are off in
  this view, and *Copy summary* joins the summaries of all domains under one
  title. The entry is not a domain of the project and is never saved.
- A panel under the results table (a split you can drag or fold away; its place
  is remembered) shows the selected host in a *Details* tab as plain text you
  can copy: the lines of the message editor tab, the breach sources with their
  dates, the previous check, the server's detail and remediation of each
  finding, the triage note and the review line. The server's texts are shown as
  text, never as HTML, so Community Edition users can read them too. Enter in
  the table moves the keyboard to the panel and Escape brings it back.
- A *Login page* tab in the same panel shows the request and response that
  Burp already stores for the selected host's login page, in Burp's own
  read-only editors, with *password* searched in the response. The lookup is
  the one *Send login page to Organizer* uses, runs in the background 300 ms
  after you stop on a row, and only while that tab is open. Answers, including
  "not found", are kept for 200 hosts, and *Look again* asks Burp once more.
  Nothing is sent to any host. It works in Professional and Community.
- The project keeps the totals of each domain after every finished domain check,
  the last 20: hosts checked, hosts with leaks, hosts at High risk and the sums of
  Infostealer, Work, Host logins and DB records (the DB records of the domain's
  whole-domain row when it was checked, else the sum over the hosts). A check that adds nothing new only moves the
  date of the last entry. The text above the table and the Markdown summary
  show a trend such as "Infostealer 4 → 9 → 12". Projects saved
  before have no history and load as before. Numbers and dates only.
- The text above the table and the Markdown summary name the top 10 breach
  sources of the domain with their dates, how many hosts name each and the sum of
  their records, with the note that one record may count for several hosts. It is
  worked out from the rows and not stored.
- *Copy for report* in the row menu copies one plain Markdown block per selected
  host, with no HTML: the counts, the risk and findings, the breach sources with
  dates, the login page seen in traffic, the check date in UTC (marked when the
  server gave a saved result), the line "Counts only, records not verified" and
  the link to the latest scan of the domain. Text from the server is escaped so
  it makes no tags, links, emphasis or table breaks in a report tool, and bare
  web addresses and e-mail addresses are broken so they do not turn into links. The triage note and status are
  never part of the block.
- *Export > Targets...* writes `hosts.txt`, `urls.txt` (`https://host/`) and
  `login-pages.txt` (`https://host` and the path of the login page seen) from the
  rows shown after the filter and search, for your own tools such as nuclei or
  httpx; the files are written whole or not at all. *Copy as URLs* in the row
  menu copies the same URLs of the selected hosts. The plugin sends nothing to
  these hosts. *Export > JSON Lines...* writes one flat JSON object per shown
  host (`host.name`, `domain`, `event.created`, `radar.risk`, `radar.stealer`,
  `radar.work`, `radar.host_logins`, `radar.db_records`, `radar.latest_breach`,
  `radar.checked_at`, `radar.in_scope`, `tool.version` and a notice that these are
  counts only) for a log store. These items are off while *All domains* is
  shown, the JSON and CSV exports and the import are unchanged, and an import
  does not read the new files.
- *Export > Burp report (HTML)...* (Professional only) writes Burp's own HTML
  report of the issues named "Hirdman Radar: ..." that Burp holds for the hosts
  of the domain on screen, matched on the same https://host/ base URL the plugin
  creates them on. It runs in the background and says so when Burp holds none.
- The line under a finished domain check offers up to three next steps as links,
  without pop-ups: "N with login pages: show" (the *Login page + leaks* filter),
  "N not checked: check the N most important" (only when all of them fit what is
  left this hour, with the same question as *Check the most important* for more
  than 50 hosts) and "N sources didn't answer: find again with Rescan" (counted from the
  sources the server said did not answer; it shows the domain and ticks *Rescan*,
  and sends nothing: you start the search with the usual button). The check link
  sends no more hosts than it showed, goes only once a job is queued, and a Private
  project still blocks sending.

### Changed

- The CSV export gets four columns at the end: `type` (the server's importance, 3
  remote access to 0 other), `triage` (the status code), `start_here` (P1 to P4)
  and `login_kind` (the login page code). The old columns and their order are
  unchanged. A value that is not known is an empty cell. *Copy as CSV* in the
  row menu keeps its own columns.
- The results table stays light on large domains. Sorting by Host and the other
  text columns is cheaper, a scan of another domain no longer redraws the table,
  and Burp's scope is asked in the background, so *Add to scope* no longer
  freezes the tab; the Scope column updates one tick later. The Jobs strip is
  redrawn only when a job's text or buttons change.
- Text columns of the results table now sort by plain character order, so upper
  case sorts before lower case. Host names and dates are unaffected.
- The "new version" line knows where the plugin came from. Installed from the
  BApp Store, it says to update in Extensions > BApp Store and shows no jar
  link. Installed from a jar, it keeps the releases link and adds how to move
  to the BApp Store version without a second copy.
- The limits line under the table shows what is left of the hourly limit, for
  example "Free limits: 50 per check, 300 per hour; 240 left now, +5 a minute",
  when the server sends it. After each finished job the plugin asks the server
  for the limits once more (never in a Private project; a failed question keeps
  the old line). The tip of *Find and check* estimates its cost when the
  subdomains of the typed domain are already known.
- The full-check line in the editor tab and the closing sentence of the
  Markdown summary use the server's `review` text for the host's most severe
  finding (plain text, at most 200 characters), so the wording changes on the
  server without a plugin release. The summary has one such line for the whole
  document. Without it, the earlier fixed text stays.
- After a domain scan the plugin asks the server once for the subdomain list
  (no hosts of the hourly limit) so the Type column is filled for every row.
- The domain card counts as checked only the hosts whose account check ran.
- An import of a newer file keeps a row whose priority this version does not
  know; the file's domain card is imported too when the domain has none.
- The DB records of a domain's root row, read from a domain scan, count the
  whole domain with all its subdomains, while a check of a host counts the host
  alone. The row is marked: its DB records cell says so in a tooltip, and the
  Markdown summary and the JSON export mark it. Change and the summary no
  longer report a false rise or fall of DB records between the two ways of
  counting.
- A host keeps one finding per kind, and the long detail text is cut to
  2000 characters. A job that receives more than 16 MB of finding texts from
  the server stops as an unexpected answer, so one job cannot fill the memory
  or make the project too large to load. Saved rows with repeated kinds are
  reduced to one finding per kind when the project opens.
- The server's answers are read as UTF-8, so a source name with non-Latin
  letters shows correctly in the table, issues and exports.
- The plugin asks the server for compressed answers (`Accept-Encoding: gzip`).
  A large re-check page then travels in a fraction of the bytes. An answer
  that inflates to more than 8 MB, or that is compressed in a way the plugin
  did not ask for, is refused as unreadable.
- The JSON export names statuses, risks and login pages with fixed codes
  (`found`, `leaks`, `clean`, `failed`; `high`, `medium`, `low`) and carries a
  `schema` number, so the names in the table can change without breaking files.
  The CSV export still has the readable names.
- Import JSON opens exports of 0.2.0 and of this version. A file from a newer
  version opens too: fields and rows this version does not know are skipped
  and listed in the import message.
- Import JSON refuses a file that lists a host twice, and one with a check
  time more than 5 minutes ahead of the clock.
- A saved check time in the future is set to the present when a project opens,
  instead of being dropped.
- Results are saved in the project in a new format. A later version can add
  data to it without losing what this version saved: a host with a status this
  version does not know shows as *Not checked yet*, and the other rows load.
- Every setting has a description in *Settings > Extensions > Hirdman Radar*:
  what leaves Burp, when to turn off TLS verification, that the Proxy
  highlight is local, and that an issue is created once per name and host.
  The panel has a short description and is found by the words breach,
  infostealer, subdomain and credentials.
- Four settings have shorter names, with the explanation moved into their
  descriptions. The names are final from now on.
- A project with many saved results opens faster: the results load in the
  background while the tab says "Loading saved results...". Checks asked for
  in the meantime wait in the Jobs list and start once the results are in, and
  so does the check of new hosts seen in traffic. If the saved results cannot
  be loaded, the tab says so and they stay in the project untouched.
- Saved results are read from the project as a stream instead of as one
  tree: a project with many results opens with a fraction of the memory it
  took before, and reading stops at the row limit.
- When Burp does not accept a save of the results (a read-only project, a full
  disk), the tab says "Results are not being saved to the project" next to the
  server line until a save works again. The Errors tab gets the first failure
  with its details, then one line every 10 minutes while it lasts, and one
  line when saving works again, instead of a full error every 30 seconds. The
  check of new hosts seen in traffic logs its failures the same way.
- While a check runs, each domain is saved to the project at most every 5
  minutes or after 200 changes to it, instead of every 30 seconds, so a long
  check no longer rewrites a large domain over and over. A finished check and
  unloading the extension still save everything at once. If Burp crashes
  during a long check, up to the last 5 minutes of its results can be lost.
- A release carries a software bill of materials (CycloneDX JSON) next to the
  jar, signed like the jar, and its notes are taken from this file.
- Find subdomains no longer waits behind a long check: subdomain searches
  have a worker of their own and answer in seconds while, for example, Check
  in-scope hosts waits for the hourly limit. Checks still go to the server
  one at a time.
- Checks you ask for (from the tab, the context menu or the request editor)
  start before checks of new hosts seen in traffic and re-checks that were
  queued earlier. A waiting job says which job it waits for.
- A job waiting for the hourly limit says when it continues, in local time
  ("Hourly limit reached. Continues at 14:05."), and a re-check says when it
  starts ("Retry at 14:05"), instead of a time left that was set once and went
  stale. After the computer slept, such a wait ends as soon as its time has
  passed, instead of waiting out the rest.
- After a quiet spell, the first result of a running check shows up to 2
  seconds sooner: the plugin no longer pauses after an empty page the server
  held open, only after a page with results (as the API asks) or an empty
  page that came back at once.
- The server's limits (*/meta*) are asked again once an hour while Burp
  runs, not only once per Server URL; if that fails, the last limits are kept
  and asked for again a few minutes later. If the server refuses a batch of
  hosts as too large, the plugin asks for the limits again and sends the rest
  in smaller batches, once per check, instead of failing every check until
  Burp restarts.
- Paging through Proxy history no longer waits while an import or a large
  check updates the results: Burp's question whether to show the Hirdman
  Radar editor tab is answered without waiting for them. Host names are
  checked without regular expressions, so a project with many results opens
  a little faster.
- The plugin runs its timers (saving, the check of new hosts seen in traffic,
  re-checks, site map batches) on one thread instead of three, and nothing of
  it is left behind after the extension is unloaded.
- In a large project, found hosts go into Target > Site map less often: when
  one look through the site map takes Burp more than 300 ms, the plugin
  gathers found hosts for 5 minutes instead of 30 seconds, and adds all of
  them when the job ends. Target no longer stalls every 30 seconds during a
  long scan. Hosts appear in the site map later, but they are the same hosts.
- Automatic issues are created in batches: the results of a job that arrive
  within a second take one look through Burp's issues instead of one per
  host, and Burp's scanner no longer waits for that look. Replaying a scan of
  hundreds of hosts costs Burp a fraction of the work. Issue names, texts and
  the rule of one issue per name and host are unchanged.
- A change of Burp's scope creates issues only for checked hosts that came
  into scope, and only when *Include out-of-scope hosts* is off. With it on
  (the default) every issue was created at the check, so a scope change costs
  nothing. A login page seen in traffic adds only the login page issue. Issues
  you deleted in Burp as false ones no longer come back after *Add to scope*
  or in a new session; *Create issues for selected hosts* still creates them
  again on purpose. Rows checked while *Create issues automatically* was off
  no longer get issues from a later scope change, only from a check or that
  menu item.
- A request of the plugin to its radar server that carries credentials added by
  a session handling rule or another extension (a cookie, an authorization
  header, a token) is dropped before it leaves Burp, and the job stops with the
  usual message about excluding the radar server from the rules. Before, such
  a request was sent once and only its answer was refused. Requests to targets
  are never touched.
- Responses of Burp AI are not searched for login pages, like those of the
  Scanner and Intruder. New in-scope hosts it contacts still count as seen in
  traffic.
- While Burp's task execution is paused (Dashboard), automatic checks of hosts
  seen in traffic wait and the Hirdman Radar tab says so. The hosts are sent
  after the resume. Checks you start yourself are not affected.
- The login page check asks for the type in the headers first and skips
  JSON, scripts, images and other explicit non-HTML responses without a guess
  by Burp, which saves work on Burp's threads for API hosts. A page with no
  clear type is still checked. A gzip or deflate page is inflated, at most
  512 KB, to look for a password field; brotli pages are skipped and use none
  of the host's page reads.
- *Find subdomains in responses* (Settings > Extensions > Hirdman Radar, on by
  default) looks in the headers and the start of the text responses Burp
  already has for new names under the domains in the results table, such as
  sso.example.com in a redirect, a Content-Security-Policy or a script. They
  are added as Not checked yet and marked "seen in responses" in the Status
  column until you check them with the usual button. Internal names, IP
  addresses and wildcards are skipped, and each response and each domain
  adds a limited number of names. Nothing is sent and no host is contacted.
  The mark is kept for the session only.

### Fixed

- The Host column of the results table and the Domain column of the All domains
  table start as wide as their longest name and are fitted again when rows
  arrive, the domain changes or the columns are rebuilt. A width you drag is
  kept until the domain changes.
- The hotkey of *Find and check domain of selected host* is now
  Ctrl+Alt+Shift+Y: Ctrl+Alt+Shift+D is already assigned in Burp. A hotkey Burp
  cannot register is logged once. Each hotkey is registered once, as Burp keeps
  one handler per combination.
- Import JSON opens every finding of an export written by 0.1.0. That version
  wrote no finding kind, and the findings of a host were merged into one.
- Cancelling a job while its server job is being created no longer leaves
  that server job running: the plugin waits for its id in the background and
  deletes it, so it does not keep checking hosts of the hourly limit or hold
  one of the two job slots of your address for up to a minute.
- Unloading the extension now stops the tab's background work too: a server
  check, a site map walk for *Check in-scope hosts*, *Add selected to scope*,
  Organizer, issues and file export or import. Work still queued is dropped,
  running work is interrupted, and work that cannot stop at once no longer
  calls Burp or the server. Unload waits a moment for the job and request
  threads and the deletes of cancelled server jobs, so no Hirdman Radar
  thread is left behind.

### Upgrading

- These settings were renamed, so their values return to the defaults:
  "Add discovered subdomains to the site map (unrequested items)" is now
  "Add discovered subdomains to the site map";
  "Re-check hosts that could not be checked (once, after 2 min)" is now
  "Re-check hosts that could not be checked";
  "Attempts when the server is unavailable (1 to 10)" is now
  "Attempts when the server is unavailable";
  "Always rescan (at most once an hour per domain)" is now "Always rescan".
- Coming from 0.1.0, "Verify the server's TLS certificate" and "Check new
  in-scope hosts seen in traffic" also return to the defaults, and "Attempts
  when the server is unavailable" keeps its value.
- Results saved by 0.1.0 or 0.2.0 move to the new format once, the first time
  the project opens with this version, and the old copies are removed. After
  that 0.2.0 cannot read the project's results; going back to 0.2.0 is not
  supported.
- 0.2.0 cannot import JSON exported by this version. Exports of 0.2.0 import
  here.

## [0.2.0] - 2026-11-21

### Added

- Burp Suite Community Edition support: everything except issues and the
  scanner check works there.
- Passive scan check (Professional): a passive audit of a host returns its
  radar issues from memory, without a new request.
- Intruder payloads: hosts from the table, all, with leaks or in scope.
- *Send login page to Organizer* with a note of the host's counts, and the
  *Login page + leaks* filter.
- Comparison with the previous check: a *Change* column, the *New since last
  check* filter and a "Since the previous check" part in the Markdown summary.
- Import of a JSON export, for viewing results offline or sharing them in a
  team without new requests.
- Optional Proxy history highlighting of hosts with leaks, and a Bambda filter
  for those items.
- The tab shows when a result is a saved one, when a newer plugin version is
  out, a non-default Server URL and turned-off TLS verification.
- A line with the result of the last finished job.

### Changed

- *Check again* asks the server for a fresh check instead of its saved result.
- Columns *Host logins* and *DB records* replace *Personal* and *DB rec*. The
  CSV export header is unchanged; a `change` column is added at the end.
- Four settings have shorter labels, so after the update they start from their
  defaults: TLS verification, checking new hosts from traffic, attempts and
  *Always rescan*.
- All dialogs open over Burp's main window; *Cancel* is the default in the send
  confirmation.
- Long texts wrap instead of being cut; the empty table explains why it is
  empty.
- Without a key, a domain scan now counts the hosts it checks against the
  hourly limit, as the server does. A scan stopped by the limit lists the rest
  as *Not checked yet* instead of failed.
- Private project disables every action that would send something, instead of
  queueing jobs that fail.
- Unexpected errors reach Burp's error log with their stack trace.
- Results are saved in the Burp project per domain. Projects from 0.1.0 load
  as before, but 0.1.0 cannot read results saved by this version.

### Fixed

- The job stops only when Burp's session handling adds credentials to the
  radar request; other added headers are noted once.
- Polling, cancelling and unloading no longer leave threads or server jobs
  behind; server answers are read strictly and capped at 8 MB.
- Issue HTML from the server is limited in depth and links.
- CSV cells that start with a formula character are defused.

## [0.1.0] - 2026-11-18

First public release.

[Unreleased]: https://github.com/grimnir/hirdman-radar-burp/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/grimnir/hirdman-radar-burp/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/grimnir/hirdman-radar-burp/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/grimnir/hirdman-radar-burp/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/grimnir/hirdman-radar-burp/releases/tag/v0.1.0

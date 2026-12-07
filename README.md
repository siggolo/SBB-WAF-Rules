# SBB-WAF-Rules – Gadix fork

## English

> **Fork changes (2026-12-07):** Cleaned-up version as an **add-on to `comodo_free` on Plesk**.
> Goal: no new false positives and no expensive checks (phase 1 only, no request or response body).
> Decisions are based on ModSecurity audit logs from two production servers (2026-12-07) and on
> checking the bot list against about 7,000 real browser user agents and 460 legitimate crawler user agents.
> The original documentation further below still describes the original state.

### Installation on Plesk

```bash
mkdir -p /etc/apache2/modsecurity.d/custom
cp stopbadbots-rules-waf-101.conf bad-bots.data restricted-files.data /etc/apache2/modsecurity.d/custom/
```

Then add this under *Tools & Settings > Web Application Firewall > Settings > Custom directives*:

```apache
Include "/etc/apache2/modsecurity.d/custom/*.conf"
```

Keep `comodo_free` selected as the rule set. Check with
`apache2ctl -t -D DUMP_INCLUDES | grep -E "comodo_free|custom"`.

Do not put the rule files into the `comodo_free` folder: Plesk replaces that folder on every
Comodo update. `userdata_bl_headers` is a Comodo file (rule 210740) and only replaces the file of
the same name there if needed. It is overwritten on every Comodo update.

### What changed

**Kept:** 1000001 (xmlrpc.php), 1000004/1000028 (404 limit), 1000012 (bot list),
1000013, 1000014, 1000017, 1000022, 1000023, 1000026. All of them now run in phase 1,
except the 404 counter (1000028), which only reads the status code.

| Rule | Change | Reason |
|---|---|---|
| 1000002/1000003 method whitelist | removed | Blocks WebDAV (Nextcloud: PROPFIND, LOCK …), CORS preflight (OPTIONS) and REST APIs (PUT/DELETE). The logs show Nextcloud being blocked server-to-server. |
| 1000005–1000007 HEAD limit | removed | More than one HEAD request per minute is normal: UptimeRobot, the internal Plesk service (`plesk-service.localdomain`), the HumHub app (`Dart/…`). Every hit in the logs was a false positive. |
| 1000004/1000028 404 limit | relaxed: more than 20 in 60 s instead of more than 5 in 180 s | In the logs it only hit scanners sending hundreds of requests per second. A limit of 5 puts real visitors at risk (missing icons, source maps, theme changes). On WordPress, the block saves a PHP bootstrap per 404. |
| 1000008, 1000009, 1000011 | merged into `bad-bots.data` | One rule instead of four. Services removed: hexometer, sitelockspider, virusdie. |
| 1000010 curl/wget/Go/Java/python | removed | Cron jobs (`curl …/wp-cron.php`), webhooks and integrations. The logs include mail autoconfiguration and security.txt requests. The scanners behind such user agents are caught by the paths they probe anyway. |
| 1000014 Host = IP | regex fixed | The old regex missed IPv6. A naive hex check would have matched hostnames such as `cafe.de`. |
| 1000015 | removed | Was commented out. |
| 1000016 wp-config | removed | Duplicate: covered by `restricted-files.data` and Comodo 210492. |
| 1000018/1000019 traversal | removed | Comodo covers URI and arguments. 1000019 hits page builder content containing `../`. No hits in the logs. |
| 1000020 shell commands | removed | `\b(curl|nc|…)\b` in all arguments hits normal text ("curl" as a hairstyle, "NC") and page builders. |
| 1000021 object injection in body | removed | Migration, backup and import plugins transfer serialized data. The cookie variant 1000022 stays. |
| 1000023 phar:// | query arguments only, phase 1 | No more request body inspection (file uploads). |
| 1000024 XXE | removed | The regex (`<!ENTITY\s+SYSTEM`) does not match real XXE payloads, which have the entity name in between. |
| 1000025 prototype pollution | removed | Targets Node.js back ends, not PHP. |
| 1000026 file names | phase 1, with URL decoding | See `restricted-files.data`. |
| 1000027 + `web-shells-php.data` | removed | The list contains HTML from web shell **responses**, but the rule checked file names, so it could never trigger. It would only make sense with response body inspection, which is expensive. |
| `bad-bots.txt` | removed | Outdated copy, not used. |

**`bad-bots.data`** (831 → 681 entries):
- removed: legitimate search engines, AI services, archives and link previews (Applebot, OAI-SearchBot,
  Meta-ExternalAgent, CCBot, Yandex, Mojeek, Seekport …), URL categorization services (Netcraft,
  Palo Alto, Webroot …) and services customers may use (iubenda, Siteimprove, Sucuri, SiteLock,
  virusdie, IndeedBot)
- removed: overly short substrings with collateral damage. Proven cases: `via` (Gmail image proxy),
  `jakarta` (LinkedIn preview), `Disco` (Discord), `Ybot` (PerplexityBot), `sbot` (AdsBot-Google),
  `OnCrawl` (matched `commoncrawl`, replaced by `oncrawl.com`). As a precaution also generic words
  that can appear in Android device names (Titan, Bolt, Leap, Ninja …)
- removed: generic HTTP libraries (GuzzleHttp, python-requests, aiohttp, Dalvik …)
- whitespace normalized (entries with double spaces never matched); duplicates and entries
  already covered by a shorter entry removed

**`restricted-files.data`:** Rule 1000026 only checks the file name without the path. None of the
161 entries containing `/` (e.g. `/composer.json`, `.ssh/`, `proc/…`, `sys/…`) could ever match.
They were removed or shortened to the file name (e.g. `composer.json`, `.DS_Store`, `auth.json`).
Duplicates removed.

**Known and deliberately kept:**
- `config.json` stays on the list. If a web app loads this file as part of normal operation,
  exclude the rule for that domain with `SecRuleRemoveById 1000026`.
- xmlrpc.php: genuine Jetpack use would need an exception. The logs only contained spoofed Jetpack user agents.

**Note:** On Plesk, switching off individual rule IDs in the UI did not take effect for these rules,
which are included via custom directives (1000007 kept firing). That is why the file itself was cleaned up.

## Deutsch

> **Fork-Anpassungen (07.12.2026):** Bereinigte Fassung als **Ergänzung zu `comodo_free` unter Plesk**.
> Ziel: keine neuen Fehlalarme, keine teuren Prüfungen (nur Phase 1, kein Request-/Response-Body).
> Grundlage der Entscheidungen: ModSecurity-Audit-Logs von zwei Produktivservern (07.12.2026) sowie
> ein Abgleich der Bot-Liste mit ca. 7.000 echten Browser- und 460 legitimen Crawler-User-Agents.
> Die Originaldokumentation folgt weiter unten. Sie beschreibt noch den ursprünglichen Stand.

### Installation unter Plesk

```bash
mkdir -p /etc/apache2/modsecurity.d/custom
cp stopbadbots-rules-waf-101.conf bad-bots.data restricted-files.data /etc/apache2/modsecurity.d/custom/
```

Dann in Plesk unter *Tools & Settings > Web Application Firewall > Settings > Custom directives*:

```apache
Include "/etc/apache2/modsecurity.d/custom/*.conf"
```

Der Regelsatz `comodo_free` bleibt ausgewählt. Prüfen mit
`apache2ctl -t -D DUMP_INCLUDES | grep -E "comodo_free|custom"`.

Die Regeldateien gehören nicht in den `comodo_free`-Ordner: Plesk ersetzt ihn bei jedem Comodo-Update.
`userdata_bl_headers` gehört nicht in den custom-Ordner, sondern ersetzt bei Bedarf die
gleichnamige Comodo-Datei (Regel 210740). Plesk überschreibt sie bei jedem Comodo-Update.

### Was geändert wurde

**Behalten:** 1000001 (xmlrpc.php), 1000004/1000028 (404-Limit), 1000012 (Bot-Liste),
1000013, 1000014, 1000017, 1000022, 1000023, 1000026. Alle laufen jetzt in Phase 1,
außer dem 404-Zähler (1000028), der nur den Statuscode liest.

| Regel | Änderung | Grund |
|---|---|---|
| 1000002/1000003 Methoden-Whitelist | entfernt | Sperrt WebDAV (Nextcloud: PROPFIND, LOCK …), CORS-Preflight (OPTIONS) und REST-APIs (PUT/DELETE). Im Log: Nextcloud-Abfrage zwischen zwei Servern geblockt. |
| 1000005–1000007 HEAD-Limit | entfernt | Mehr als 1 HEAD pro Minute ist normal: UptimeRobot, Plesk-Dienst (`plesk-service.localdomain`), HumHub-App (`Dart/…`). Im Log ausschließlich Fehlalarme. |
| 1000004/1000028 404-Limit | entschärft: mehr als 20 in 60 s statt mehr als 5 in 180 s | Im Log traf es nur Scanner mit Hunderten Anfragen pro Sekunde. Bei 5 wären echte Besucher bei fehlenden Icons, Source-Maps oder einem Theme-Wechsel gefährdet. Bei WordPress spart die Sperre den PHP-Start je 404. |
| 1000008, 1000009, 1000011 | in `bad-bots.data` zusammengeführt | Eine Regel statt vier. Dienste entfernt: hexometer, sitelockspider, virusdie. |
| 1000010 curl/wget/Go/Java/python | entfernt | Cronjobs (`curl …/wp-cron.php`), Webhooks und Integrationen. Im Log z. B. die Mail-Autokonfiguration und security.txt. Die Scanner dahinter werden ohnehin über die abgefragten Pfade erkannt. |
| 1000014 Host = IP | Regex korrigiert | Die alte Regex erfasste IPv6 nicht. Eine naive Hex-Prüfung hätte Hostnamen wie `cafe.de` getroffen. |
| 1000015 | entfernt | War auskommentiert. |
| 1000016 wp-config | entfernt | Doppelt: `restricted-files.data` und Comodo 210492 decken das ab. |
| 1000018/1000019 Traversal | entfernt | Comodo deckt URI und Parameter ab. 1000019 trifft Page-Builder-Inhalte mit `../`. Im Log kein Treffer. |
| 1000020 Shell-Befehle | entfernt | `\b(curl|nc|…)\b` in allen Parametern trifft normale Texte („Locken/curl“, „NC“) und Page-Builder. |
| 1000021 Object-Injection im Body | entfernt | Migrations-, Backup- und Import-Plugins übertragen serialisierte Daten. Die Cookie-Variante 1000022 bleibt. |
| 1000023 phar:// | nur Query-Parameter, Phase 1 | Keine Request-Body-Analyse mehr (Datei-Uploads). |
| 1000024 XXE | entfernt | Die Regex (`<!ENTITY\s+SYSTEM`) passt nicht auf echte XXE-Payloads (dort steht der Entity-Name dazwischen). |
| 1000025 Prototype Pollution | entfernt | Betrifft Node.js-Backends, nicht PHP. |
| 1000026 Dateinamen | Phase 1, mit URL-Dekodierung | Siehe `restricted-files.data`. |
| 1000027 + `web-shells-php.data` | entfernt | Die Liste enthält HTML aus den **Antworten** von Web-Shells, die Regel prüfte aber Dateinamen. Sie konnte nie anschlagen. Sinnvoll wäre sie nur mit Response-Body-Analyse (teuer). |
| `bad-bots.txt` | entfernt | Veraltete Kopie, wurde nicht verwendet. |

**`bad-bots.data`** (831 → 681 Einträge):
- entfernt: legitime Suchmaschinen, KI-Dienste, Archive und Link-Vorschauen (Applebot, OAI-SearchBot,
  Meta-ExternalAgent, CCBot, Yandex, Mojeek, Seekport …), URL-Kategorisierer (Netcraft, Palo Alto,
  Webroot …) und Kunden-Dienste (iubenda, Siteimprove, Sucuri, SiteLock, virusdie, IndeedBot)
- entfernt: zu kurze Teilstrings mit Kollateralschaden. Belegte Fälle: `via` (Gmail-Bildproxy),
  `jakarta` (LinkedIn-Vorschau), `Disco` (Discord), `Ybot` (PerplexityBot), `sbot` (AdsBot-Google),
  `OnCrawl` (traf `commoncrawl`, ersetzt durch `oncrawl.com`). Vorsorglich auch allgemeine Wörter,
  die in Gerätenamen von Android-User-Agents vorkommen können (Titan, Bolt, Leap, Ninja …).
- entfernt: generische HTTP-Bibliotheken (GuzzleHttp, python-requests, aiohttp, Dalvik …)
- Leerzeichen vereinheitlicht (Einträge mit doppelten Leerzeichen trafen nie), Dubletten und
  Einträge entfernt, die ein kürzerer Eintrag schon abdeckt

**`restricted-files.data`:** Regel 1000026 prüft nur den Dateinamen ohne Pfad. Alle 161 Einträge
mit `/` (z. B. `/composer.json`, `.ssh/`, `proc/…`, `sys/…`) konnten nie treffen. Sie sind entfernt
oder auf den Dateinamen gekürzt (z. B. `composer.json`, `.DS_Store`, `auth.json`).
Dubletten sind raus.

**Bekannt, bewusst behalten:**
- `config.json` steht weiterhin in der Liste. Falls eine Web-App diese Datei regulär lädt, die Regel
  für diese Domain per `SecRuleRemoveById 1000026` ausnehmen.
- xmlrpc.php: Echte Jetpack-Nutzung bräuchte eine Ausnahme. Im Log waren nur gefälschte Jetpack-UAs.

**Hinweis:** Das Ausschalten einzelner Regel-IDs über die Plesk-Oberfläche griff am 07.12.
für diese per Custom Directive eingebundenen Regeln nicht (1000007 schlug weiter an).
Deshalb wurde die Datei selbst bereinigt.

---

# 🛡️ Comodo ModSecurity WAF Rules Update: The 2026 Solution

> **Important:** These rules are designed **exclusively** to work with and enhance the **Comodo WAF** rule set.  
> They are **not** a standalone firewall and should not be used without Comodo's core rules already in place.

For reference, you can find the original Comodo WAF rules that inspired this project right here: https://github.com/sminozzi/stopbadbots-comodo

The default **Comodo WAF** is a strong foundation for web security.  
However, many modern threats are **behavior-based**, involving bots that scan, probe, and attempt brute-force attacks.  
This custom ruleset from **StopBadBots** adds **proactive protection** to stop these threats **before** they can cause harm.


---

## 🚀 1. Why Add These Rules?
**To begin with, these rules can double the number of blocked threats. See below for why.**

Our ruleset is engineered to provide a multi-layered security upgrade, combining intelligent behavioral analysis with an extensive, up-to-date knowledge base of known threats.

✅ **Powered by Comprehensive & Up-to-Date Blocklists**  
The core strength of our WAF comes from three external data files containing hundreds of current threat signatures. This includes extensive, curated lists for:
*   **Unwanted Bots & AI Crawlers (`bad-bots.data`)**
*   **Known Web Shell Filenames (`web-shells-php.data`)**
*   **Sensitive & Restricted Files (`restricted-files.data`)**  
This approach makes it incredibly simple to keep your defenses current and to customize the ruleset by adding your own block targets or whitelisting entries.

✅ **Proactive Behavioral Blocking**  
Stops attackers during their initial reconnaissance phase before they can find a vulnerability. Our rules automatically identify and block malicious patterns like vulnerability scans (too many 404s), rapid `HEAD` requests, and direct probing by IP address.

✅ **Advanced Threat Protection**  
Provides a strong, signature-based defense against a wide range of critical web application attacks, including Remote Code Execution (RCE), PHP Object Injection, Cross-Site Scripting (XSS), and Directory Traversal.

✅ **Optimized for Performance**  
Saves server resources by blocking threats at the earliest possible stage. By rejecting bad bots and obvious attacks before they reach your application, it significantly reduces CPU, RAM, and database load.

✅ **Battle-Tested and Reliable**  
This is not a theoretical ruleset. It was built and refined based on the analysis of real-world traffic and attack vectors from high-traffic websites, ensuring the rules are effective against the actual techniques attackers use today.

---

## ⚙️ 2. Installation Guide

**The installation is very simple.**

> ⚠️ **Backup First:** Always make a backup before editing your WAF configuration.  
> Incorrect changes can make your site go offline.

### 1️⃣ Download the Ruleset
📥 Download all files 

After downloading, unzip the package. You will find:
- `guide.md` → Documentation 
- `stopbadbots-rules-waf.conf` → main rules file
- `web-shells-php.data` → List of known web shell filenames
- `bad-bots.data` → List of unwanted bot User-Agents
- `restricted-files.data` → List of sensitive/restricted filenames
- `userdata_bl_headers` → Extended header blacklist for modern threats
- `readme.md` → General information file with a brief description, installation steps, and usage guide.


### 2️⃣ Locate Your Comodo Rules Directory
On most **CWP (Control Web Panel)** servers, the rules folder is:
```bash
/usr/local/apache/modsecurity-cwaf/rules/
```

---

### 3️⃣ Upload the Files
Copy all:
```text
stopbadbots-rules-waf.conf
web-shells-php.data
bad-bots.data
restricted-files.data
userdata_bl_headers
```

---

### 4️⃣ Activate the Ruleset
Edit your ModSecurity configuration (`modsecurity.conf` or a custom include file)  
and add at the end:
```apache
Include /usr/local/apache/modsecurity-cwaf/rules/stopbadbots-waf.conf
```

---

### 5️⃣ Test & Restart Apache
Check syntax:
```bash
apachectl configtest
```
If you see:
```
Syntax OK
```
Restart Apache:
```bash
service httpd restart
```


### 6️⃣ Whitelist your own server
Since new and powerful rules have been added, don't forget to whitelist your own server's IP address.


✅ **Done!** Your new WAF rules are now active.


---

## ❤️ 3. Support & Contribution

This ruleset is maintained in our free time. You can help us:

- ⭐ **Star this repository** on GitHub  
- 📣 **Share** with other webmasters and developers  
- 🐛 **Report issues & false positives** in the issues section  
- 🔌 **Install our free [StopBadBots WordPress Plugin](https://stopbadbots.com/)**  

---

### **FAQ - Frequently Asked Questions**

**1. What is ModSecurity?**

ModSecurity, often referred to as "ModSec," is an open-source Web Application Firewall (WAF) that acts as a powerful shield for your web applications. It works by inspecting incoming traffic to your server in real-time and blocking malicious requests—such as SQL injection, Cross-Site Scripting (XSS), and brute force attacks—before they can even reach your website. Think of it as a security guard that checks everyone's ID at the door, ensuring that only safe traffic gets through while keeping hackers and bad bots out.

**2. Do I need special access to install these rules?**

Yes. You must have root or sudo access to your VPS or Dedicated Server to be able to install the rules and make the necessary configuration changes.

**3. Are the original Comodo WAF rules still updated?**

No. The Comodo WAF is considered a discontinued product and has not received rule updates since early 2024. Sticking with the old rules can leave your server vulnerable to new threats. The SBB-WAF rules were created to solve this exact problem by offering modern, continuous protection.

**4. Why does my control panel (Plesk, cPanel, DirectAdmin) show an error when trying to update the Comodo rules?**

Your panel tries to download updates from `waf.comodo.com`, a server that is often inaccessible or unresponsive because the service has been discontinued.

**5. Are the SBB-WAF rules free? What's the difference with the commercial version?**

Yes, the SBB-WAF rule set available on GitHub is **completely free**. It provides a robust and updated layer of protection for 2025. We do not offer a commercial version.

**6. Do I need to uninstall the old Comodo rules before installing the SBB-WAF rules?**

No. Our process is designed to enhance, not replace. We keep the original Comodo rules as a stable foundation and automatically add our SBB-WAF rules as a powerful new layer of protection. This ensures you get a modern defense against today's threats without losing the core protection you already have. 

**7. Is the installation compatible with my control panel (cPanel, Plesk, DirectAdmin)?**

This document provides the manual installation instructions.

**8. Can these rules cause "false positives" and block my website's functionality (e.g., WordPress, WooCommerce)?**

The SBB-WAF rules are developed based on over 10 years of data from our WordPress plugin, which allows us to minimize the chance of false positives on popular platforms. While any WAF can occasionally block a legitimate action, our rules are fine-tuned to be effective without compromising functionality. If an issue occurs, specific rules can be disabled.

**9. How often are the SBB-WAF rules updated?**

The free rule set available on GitHub is a stable and updated version for 2025. New versions will be released as needed.

**10. What makes the SBB-WAF rules better than the old Comodo rules?**

The SBB-WAF rules supplement Comodo's solid foundation with protections against modern threats. They are focused on blocking aggressive bots, vulnerability scanners, access attempts to sensitive files (like `xmlrpc.php`), and recent attack vectors that the outdated Comodo rules do not cover. In our tests, the combination of rules doubled the effectiveness of blocking malicious traffic.

**11. Does the installation require advanced technical knowledge?**

If you have SSH access to your server and can run basic commands, the installation is quite straightforward. Our step-by-step guide is designed to be clear and easy to follow. Simply copy, paste, and execute the provided commands.

**12. Is it safe to use rules from a third party instead of the official Comodo ones?**

Given that the "official" Comodo rules are no longer maintained, using an updated alternative is safer than using rules from 2024. Our company, StopBadBots, has over a decade of experience in website security, with a plugin active on thousands of WordPress installations. Our reputation is built on providing effective and trustworthy protection.

**Free ModSecurity Lite Console Tool**
https://github.com/sminozzi/modsecurity-lite-console


**Together, we make the web safer!**  
Maintained with 💙 by [StopBadBots](https://stopbadbots.com/sbb-waf-rules/)


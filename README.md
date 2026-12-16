<h1 align="center">
  <a href="https://github.com/enablesecurity/wafw00f"><img src="https://i.imgur.com/uAgp49o.png" alt="wafw00f"/></a>
  <br>
  WAFW00F
</h1>
<p align="center">
  <b>The Web Application Firewall Fingerprinting Tool.</b>
  <br>
  <b>
    &mdash; From <a href="https://enablesecurity.com">Enable Security</a>
  </b>
</p>
<p align="center">
  <a href="https://docs.python.org/3/download.html">
    <img src="https://img.shields.io/badge/Python-3.10+-green.svg">
  </a>
  <a href="https://github.com/EnableSecurity/wafw00f/releases">
    <img src="https://img.shields.io/badge/Version-2.4.2%20(stable)-blue.svg">
  </a>
  <a href="https://github.com/EnableSecurity/wafw00f/blob/master/LICENSE">
    <img src="https://img.shields.io/badge/License-BSD%203%20Clause-orange.svg">
  </a>
</p>

This fork of [WAFW00F](https://github.com/EnableSecurity/wafw00f) adds a
**reconnaissance** step to every scan (DNS, ping, HTTP/HTTPS status, TLS
certificate, WHOIS, technologies and Geo/ASN), **target lists from CSV files**
and a **one-row-per-target CSV report** ready for Excel.

> Only scan systems you own or are authorised to test. The WAF detection sends
> requests that contain attack strings, and the Geo/ASN lookup sends the target's
> public IP address to [ip-api.com](https://ip-api.com).

## Table of contents

- [How does it work?](#how-does-it-work)
- [What does it detect?](#what-does-it-detect)
- [How do I install it?](#how-do-i-install-it)
- [How do I use it?](#how-do-i-use-it)
- [Reconnaissance](#reconnaissance)
- [Scanning a list of domains](#scanning-a-list-of-domains)
- [Output formats](#output-formats)
- [Final Words](#final-words)

## How does it work?

To do its magic, WAFW00F does the following:

- Runs the [reconnaissance checks](#reconnaissance) on the target in parallel
  (skipped with `--no-recon`).
- Sends a _normal_ HTTP request and analyses the response; this identifies a
  number of WAF solutions.
- If that is not successful, it sends a number of (potentially malicious) HTTP
  requests and uses simple logic to deduce which WAF it is.
- If that is also not successful, it analyses the responses previously
  returned and uses another simple algorithm to guess if a WAF or security
  solution is actively responding to our attacks.

## What does it detect?

WAFW00F can detect a number of firewalls, a list of which is as below:

```
$ wafw00f -l


                  ?              ,.   (   .      )        .      "
          __        ??          ("     )  )'     ,'        )  . (`     '`
    (___()'`;   ???          .; )  ' (( (" )    ;(,     ((  (  ;)  "  )")
    /,___ /`                 _"., ,._'_.,)_(..,( . )_  _' )_') (. _..( ' )
    \\   \\                 |____|____|____|____|____|____|____|____|____|

                                ~ WAFW00F : v2.4.2 ~
                  ~ Sniffing Web Application Firewalls since 2009 ~

[+] Can test for these WAFs:

  WAF Name                        Manufacturer
  --------                        ------------

  360PanYun                        360 Technologies
  360WangZhanBao                   360 Technologies
  ACE XML Gateway                  Cisco
  ASP.NET Generic                  Microsoft
  ASPA Firewall                    ASPA Engineering Co.
  AWS Elastic Load Balancer        Amazon
  AireeCDN                         Airee
  Airlock                          Phion/Ergon
  Alert Logic                      Alert Logic
  AliYunDun                        Alibaba Cloud Computing
  AnYu                             AnYu Technologies
  Anquanbao                        Anquanbao
  Anubis                           Techaro
  AppWall                          Radware
  Approach                         Approach
  Armor Defense                    Armor
  ArvanCloud                       ArvanCloud
  Astra                            Czar Securities
  Azion Edge Firewall              Azion
  Azure Application Gateway        Microsoft
  Azure Front Door                 Microsoft
  BIG-IP AP Manager                F5 Networks
  BIG-IP AppSec Manager            F5 Networks
  BIG-IP Local Traffic Manager     F5 Networks
  Barikode                         Ethic Ninja
  Barracuda                        Barracuda Networks
  Baffin Bay                       Mastercard
  Bekchy                           Faydata Technologies Inc.
  Beluga CDN                       Beluga
  BinarySec                        BinarySec
  BitNinja                         BitNinja
  BlockDoS                         BlockDoS
  Bluedon                          Bluedon IST
  BulletProof Security Pro         AITpro Security
  CacheFly CDN                     CacheFly
  CacheWall                        Varnish
  CdnNS Application Gateway        CdnNs/WdidcNet
  ChinaCache Load Balancer         ChinaCache
  Chuang Yu Shield                 Yunaq
  Cloud Protector                  Rohde & Schwarz CyberSecurity
  Cloudbric                        Penta Security
  Cloudflare                       Cloudflare Inc.
  Cloudfloor                       Cloudfloor DNS
  Cloudfront                       Amazon
  Comodo cWatch                    Comodo CyberSecurity
  CrawlProtect                     Jean-Denis Brun
  DDoS-GUARD                       DDOS-GUARD CORP.
  DOSarrest                        DOSarrest Internet Security
  DataPower                        IBM
  DenyALL                          Rohde & Schwarz CyberSecurity
  Distil                           Distil Networks
  DotDefender                      Applicure Technologies
  DynamicWeb Injection Check       DynamicWeb
  Edgecast                         Verizon Digital Media
  Eisoo Cloud Firewall             Eisoo
  Envoy                            EnvoyProxy
  Expression Engine                EllisLab
  Fastly                           Fastly CDN
  FirePass                         F5 Networks
  FortiGate                        Fortinet
  FortiGuard                       Fortinet
  FortiWeb                         Fortinet
  GoDaddy Website Protection       GoDaddy
  Google Cloud App Armor           Google Cloud
  Greywizard                       Grey Wizard
  Huawei Cloud Firewall            Huawei
  HyperGuard                       Art of Defense
  ISA Server                       Microsoft
  Imunify360                       CloudLinux
  Incapsula                        Imperva Inc.
  IndusGuard                       Indusface
  Instart DX                       Instart Logic
  Janusec Application Gateway      Janusec
  Jiasule                          Jiasule
  KS-WAF                           KnownSec
  Kemp LoadMaster                  Progress Software
  KeyCDN                           KeyCDN
  Kona SiteDefender                Akamai
  LimeLight CDN                    LimeLight
  Link11 WAAP                      Link11
  LiteSpeed                        LiteSpeed Technologies
  Malcare                          Inactiv
  MaxCDN                           MaxCDN
  Mission Control Shield           Mission Control
  ModSecurity                      SpiderLabs
  NAXSI                            NBS Systems
  NSFocus                          NSFocus Global Inc.
  Nemesida                         PentestIt
  NetContinuum                     Barracuda Networks
  NetScaler AppFirewall            Citrix Systems
  NevisProxy                       AdNovum
  Newdefend                        NewDefend
  NexusGuard Firewall              NexusGuard
  NinjaFirewall                    NinTechNet
  NullDDoS Protection              NullDDoS
  OnMessage Shield                 BlackBaud
  Open-Resty Lua Nginx             FLOSS
  Oracle Cloud                     Oracle
  PT Application Firewall          Positive Technologies
  Palo Alto Next Gen Firewall      Palo Alto Networks
  PentaWAF                         Global Network Services
  PerimeterX                       PerimeterX
  PowerCDN                         PowerCDN
  Profense                         ArmorLogic
  Puhui                            Puhui
  Qcloud                           Tencent Cloud
  Qiniu                            Qiniu CDN
  Qrator                           Qrator
  RSFirewall                       RSJoomla!
  RayWAF                           WebRay Solutions
  Reblaze                          Reblaze
  Reflected Networks               Reflected Networks
  RequestValidationMode            Microsoft
  SEnginx                          Neusoft
  Sabre Firewall                   Sabre
  Safe3 Web Firewall               Safe3
  Safedog                          SafeDog
  Safeline                         Chaitin Tech.
  Scutum                           Secure Sky Technology Inc.
  SecKing                          SecKing
  SecuPress WP Security            SecuPress
  Secure Entry                     United Security Providers
  SecureSphere                     Imperva Inc.
  ServerDefender VP                Port80 Software
  Shadow Daemon                    Zecure
  Shield Security                  One Dollar Plugin
  SiteGround                       SiteGround
  SiteGuard                        EG Secure Solutions Inc.
  Sitelock                         TrueShield
  SonicWall                        Dell
  Squarespace                      Squarespace
  SquidProxy IDS                   SquidProxy
  StackPath                        StackPath
  Sucuri CloudProxy                Sucuri Inc.
  Tencent Cloud Firewall           Tencent Technologies
  Teros                            Citrix Systems
  ThreatX                          A10 Networks
  Trafficshield                    F5 Networks
  TransIP Web Firewall             TransIP
  UEWaf                            UCloud
  URLMaster SecurityCheck          iFinity/DotNetNuke
  URLScan                          Microsoft
  UTM Web Protection               Sophos
  Variti                           Variti
  Varnish                          OWASP
  Vercel WAF                       Vercel
  Viettel                          Cloudrity
  VirusDie                         VirusDie LLC
  WP Cerber Security               Cerber Tech
  WTS-WAF                          WTS
  Wallarm                          Wallarm Inc.
  WatchGuard                       WatchGuard Technologies
  WebARX                           WebARX Security Solutions
  WebKnight                        AQTRONIX
  WebLand                          WebLand
  WebSEAL                          IBM
  WebTotem                         WebTotem
  West263 CDN                      West263CDN
  Wordfence                        Defiant
  XLabs Security WAF               XLabs
  Xuanwudun                        Xuanwudun
  YXLink                           YxLink Technologies
  Yundun                           Yundun
  Yunjiasu                         Baidu Cloud Computing
  Yunsuo                           Yunsuo
  ZScaler                          Accenture
  Zenedge                          Zenedge
  aeSecure                         aeSecure
  eEye SecureIIS                   BeyondTrust
  pkSecurity IDS                   pkSec
  wpmudev WAF                      Incsub
  Shieldon Firewall                Shieldon.io
```

## How do I install it?

### Requirements

- Python 3.10 or later.
- The Python dependencies (`requests`, `requests[socks]` and `dnspython`) are
  installed automatically by pip.
- Optional: a system `ping` command for ICMP pings (`iputils-ping` on
  Debian/Ubuntu; included in macOS and Windows). Without it, or when ICMP is
  filtered, reachability is measured with a TCP connection instead.
- For complete results, outbound access to TCP port 43 (WHOIS servers) and to
  `ip-api.com` (Geo/ASN). When they are blocked, those checks are reported as
  errors and the rest of the scan continues.

### Install from GitHub (recommended)

```
python3 -m pip install git+https://github.com/neavus-23/wafw00fy.git
```

or with [pipx](https://pipx.pypa.io/):

```
pipx install git+https://github.com/neavus-23/wafw00fy.git
```

> **Note:** `pip install wafw00f` installs the original package from PyPI,
> which does not include the reconnaissance and CSV features. Both packages are
> named `wafw00f` and share the version number, so if the PyPI version is
> already installed, pip keeps it. Replace it with either of:
>
> ```
> python3 -m pip uninstall -y wafw00f
> python3 -m pip install git+https://github.com/neavus-23/wafw00fy.git
> ```
>
> ```
> python3 -m pip install --force-reinstall git+https://github.com/neavus-23/wafw00fy.git
> ```
>
> Check with `wafw00f --help`: the fork lists the `--no-recon` option.

### From source (local copy)

Use this to keep a local copy of the repository on your computer. A virtual
environment keeps it separate from other Python packages, including the
original `wafw00f`.

**1. Get the code**, with Git:

```
git clone https://github.com/neavus-23/wafw00fy.git
cd wafw00fy
```

or without Git: on the repository page click **Code → Download ZIP**, extract
it and open a terminal in the `wafw00fy-master` folder.

**2. Create and activate a virtual environment**

Linux / macOS:

```
python3 -m venv .venv
source .venv/bin/activate
```

Windows (PowerShell):

```
py -m venv .venv
.venv\Scripts\Activate.ps1
```

If PowerShell refuses to run the script, run
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once and activate again.
In the classic command prompt (CMD) use `.venv\Scripts\activate.bat`. When it is
active, the prompt starts with `(.venv)`.

**3. Install**

```
python -m pip install --upgrade pip
python -m pip install -e .
```

`-e` (editable) means local changes and `git pull` take effect without
reinstalling. The dependencies, `dnspython` included, are installed
automatically.

**4. Check**

```
wafw00f --version
wafw00f --help
```

The help must list `--no-recon`. If it does not, another `wafw00f` is being
run: make sure the virtual environment is active.

**5. Day to day**

- Activate the environment in every new terminal before running `wafw00f`
  (`source .venv/bin/activate` or `.venv\Scripts\Activate.ps1`).
- Update with `git pull`; if the dependencies changed, run
  `python -m pip install -e .` again. With the ZIP, download it again.
- Leave the environment with `deactivate`. To uninstall, delete the folder.

### Via Docker

Clone this repository first and build the image:

```
docker build . -t wafw00f
docker run --rm -it wafw00f https://example.com
```

To scan a list and keep the report, mount a folder:

```
docker run --rm -v "$PWD:/data" wafw00f -i /data/targets.csv -o /data/report.csv
```

### For development

```
python3 -m pip install -e . pytest pytest-mock responses
pytest
```

The `dev` extra (`pip install -e .[dev]`) also installs `prospector`, which may
fail to build on recent Python versions; in that case install the test tools as
shown above.

## How do I use it?

Pass one or more URLs as arguments. A bare domain is scanned over `https://`.

```
$ wafw00f https://example.org

                   ______
                  /      \
                 (  Woof! )
                  \  ____/                      )
                  ,,                           ) (_
             .-. -    _______                 ( |__|
            ()``; |==|_______)                .)|__|
            / ('        /|\                  (  |__|
        (  /  )        / | \                  . |__|
         \(_)_))      /  |  \                   |__|

                    ~ WAFW00F : v2.4.2 ~
    The Web Application Firewall Fingerprinting Toolkit

[*] Checking https://example.org
[*] Reconnaissance of example.org
[DNS]
    A:                     93.184.215.14
    AAAA:                  2606:2800:21f:cb07:6820:80da:af6b:8b2c
    NS:                    a.iana-servers.net, b.iana-servers.net
    TXT:                   v=spf1 -all
    SPF:                   v=spf1 -all
    DMARC:                 v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s
[Ping]
    Reachable:             yes
    Method:                icmp
    RTT (ms):              min 10.1 / avg 11.4 / max 12.8
    Packet loss (%):       0.0
[HTTP/HTTPS]
    HTTP:                  301 Moved Permanently (98.2 ms)
      Redirects to:        https://example.org/ -> 200
    HTTPS:                 200 OK (121.5 ms)
    HTTP -> HTTPS:         yes
[TLS]
    Valid:                 yes
    Subject:               www.example.org
    Issuer:                DigiCert Inc
    SAN:                   www.example.org, example.org
    Valid until:           Mar  1 23:59:59 2027 GMT (75 days)
    Protocol:              TLSv1.3 TLS_AES_256_GCM_SHA384
[WHOIS]
    Domain:                example.org
    Registrar:             ICANN
    Created:               1995-08-31T04:00:00Z
    Expires:               2027-08-30T04:00:00Z
    Updated:               2026-08-14T07:01:39Z
    Name servers:          a.iana-servers.net, b.iana-servers.net
[Technologies]
    Server:                ECAcc (nyd/D184)
    Detected:              -
    Security headers:      -
    Missing headers:       Strict-Transport-Security, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
    robots.txt:            not found
    security.txt:          not found
[Geo/ASN]
    Location:              Norwell, Massachusetts, United States
    ISP / Org:             Edgecast Inc. / Edgecast Inc.
    ASN:                   AS15133 Edgecast Inc.
    Hosting:               True
[+] The site https://example.org is behind Edgecast (Verizon Digital Media) WAF.
[~] Number of requests: 2
```

The values above are illustrative. Use `--no-recon` to get only the WAF result.

### Command line options

| Option | Description |
|---|---|
| `-h`, `--help` | Show the help message and exit. |
| `-v`, `--verbose` | Enable verbosity; repeat (`-vv`, `-vvv`) for more. |
| `-a`, `--findall` | Find all WAFs that match the signatures instead of stopping at the first one. |
| `-r`, `--noredirect` | Do not follow redirections given by 3xx responses. |
| `-t TEST`, `--test=TEST` | Test for one specific WAF (see `--list`; quote names with spaces, e.g. `"AireeCDN (Airee)"`). |
| `-o OUTPUT`, `--output=OUTPUT` | Write the results to a file; the format follows the extension (`.csv`, `.json`, anything else is text). Use `-` for stdout. See [Output formats](#output-formats). |
| `-f FORMAT`, `--format=FORMAT` | Force the output format: `csv`, `json` or `text`. |
| `-i INPUT`, `--input-file=INPUT` | Read targets from a csv, json or text file. See [Scanning a list of domains](#scanning-a-list-of-domains). |
| `-l`, `--list` | List all WAFs that WAFW00F is able to detect. |
| `-p PROXY`, `--proxy=PROXY` | Use an HTTP or SOCKS proxy, e.g. `http://hostname:8080`, `socks5://hostname:1080`, `http://user:pass@hostname:8080`. |
| `-V`, `--version` | Print the version and exit. |
| `-H HEADERS`, `--headers=HEADERS` | Read custom headers (one `Name: value` per line) from a file to replace the default header set. |
| `-T TIMEOUT`, `--timeout=TIMEOUT` | Timeout in seconds for each request and check (default 7). |
| `--no-colors` | Disable ANSI colours in the output. |
| `--no-recon` | Skip the reconnaissance checks and only detect WAFs. |

### Examples

```
# Several targets at once
wafw00f example.com https://example.org http://example.net:8080/

# Report every matching WAF, not only the first one
wafw00f -a https://example.org

# Check for one specific WAF
wafw00f -t "Cloudflare (Cloudflare Inc.)" https://example.org

# Through a proxy, with custom headers and a longer timeout
wafw00f -p socks5://127.0.0.1:1080 -H headers.txt -T 15 https://example.org

# WAF detection only, as JSON on stdout
wafw00f --no-recon -o - -f json https://example.org
```

## Reconnaissance

Unless `--no-recon` is given, every scan runs these checks in parallel and
prints them before the WAF result:

| Check | What is reported |
|---|---|
| DNS | A, AAAA, CNAME, MX, NS, TXT and SOA records, SPF and DMARC. Names that only exist in the hosts file (e.g. `localhost`) are resolved with the system resolver. |
| Ping | ICMP ping with the system `ping` command. Falls back to a TCP connection (to the port of the URL first, then 443 and 80) when ICMP is unavailable or filtered. |
| HTTP/HTTPS | Status code, reason and response time of both `http://` and `https://`, the redirect chain, and whether HTTP redirects to HTTPS. |
| TLS | Certificate subject, issuer, SANs, validity dates, days to expiry, TLS version and cipher. Invalid certificates (self-signed, expired...) are still described, with the reason. |
| WHOIS | Registrar, creation, expiry and update dates and name servers, queried directly on port 43 following the IANA referral. |
| Technologies | `Server`, `X-Powered-By` and similar headers, CMS/framework hints, present and missing security headers, and whether `robots.txt` and `security.txt` exist. |
| Geo/ASN | Country, city, ISP, organization and ASN of the resolved IP, from [ip-api.com](https://ip-api.com). |

Notes:
- A check that fails is shown as `Error:` and never stops the scan. A check that
  does not apply is shown as `Skipped:` (WHOIS of an IP address or of a reserved
  name such as `localhost`, `.test` or `.local`; Geo/ASN of a private IP).
- Private, loopback and other non-public IP addresses are never sent to
  ip-api.com.
- A port in the URL (`http://example.com:8080/`) is used for the check of that
  scheme, for the TCP ping and, for `https://` URLs, for the TLS check. The other
  scheme is checked on its default port.
- With `--proxy`, only the HTTP/HTTPS checks go through the proxy; ping, DNS,
  WHOIS, TLS and Geo/ASN connect directly.

## Scanning a list of domains

Pass a file with `-i`. The format follows the extension:

- **CSV** (`.csv`): files can be saved straight from Excel. Comma, semicolon,
  tab or `|` separators, UTF-8 (with or without BOM) and the Windows ANSI
  encoding are detected automatically. The column with the domains must be
  named one of `url`, `domain`, `host`, `hostname`, `website`, `site`,
  `target`, `dominio`, `sitio` or `equipo` (case insensitive); other columns
  are ignored. A one-column file without a header also works.
- **JSON** (`.json`): a list of strings, or of objects with one of the column
  names above, e.g. `[{"url": "example.com"}, "example.org"]`.
- **Text** (any other extension): one target per line.

Each entry may be a bare domain (`example.com`, scanned over https), a full URL
(`http://example.com/`) or a URL with a port (`https://example.com:8443/`).
Blank entries, entries starting with `#` and duplicates are skipped. See
[docs/targets-example.csv](docs/targets-example.csv):

```
domain;name;notes
example.com;Main site;Production
https://shop.example.com/;Shop;
http://intranet.example.local:8080/;Intranet;Internal port
```

```
wafw00f -i targets.csv -o report.csv
```

## Output formats

Choose the format with the extension of `-o`, or force it with `-f`.

| Format | Content |
|---|---|
| Text | One line per result: URL, `firewall (manufacturer)` and the trigger URL. |
| JSON | One object per detected WAF (or one per target when none is found) with `url`, `detected`, `firewall`, `manufacturer`, `trigger_url` and, unless `--no-recon`, a `recon` object with the full data of every check. |
| CSV | A report with **one row per target**, described below. |

### CSV report

Every target of the list gets exactly one row, including sites that are down.
The file is made for Excel in a Spanish locale: `;` separator, UTF-8 with BOM
(files only; output to stdout has no BOM) and decimal commas. Columns:

| Group | Columns |
|---|---|
| Target | Target, Host, Site Status (Up/Down) |
| WAF | WAF Detected (Yes/No/Unknown), WAF, Manufacturer, Detection Method (Signature / Generic), Detection Reason, Trigger URL |
| DNS | IP Address, IPv4 Addresses, IPv6 Addresses, CNAME, Name Servers, MX Records, SPF, DMARC |
| Ping | Ping Reachable, Ping Method (ICMP / TCP:port), Ping Avg (ms), Packet Loss (%) |
| HTTP/HTTPS | HTTP Status, HTTP Response (ms), HTTPS Status, HTTPS Response (ms), HTTP to HTTPS Redirect, Final URL |
| TLS | TLS Valid, TLS Validation Error, TLS Subject, TLS Issuer, TLS SANs, TLS Valid From, TLS Valid Until, TLS Days to Expiry, TLS Protocol |
| WHOIS | Registrar, Domain Created, Domain Expires, WHOIS Name Servers |
| Technologies | Server, X-Powered-By, Technologies, Security Headers Present, Security Headers Missing, robots.txt, security.txt |
| Geo/ASN | Country, City, ISP, Organization, ASN, Hosting Provider |
| Diagnostics | Check Errors (checks that failed), Skipped Checks (checks that do not apply), Scanned At (UTC) |

- Several WAFs found for one target (`-a`) share one cell, separated by `; `.
- Dates use `YYYY-MM-DD`, and every cell is kept on a single line.
- Cells that a spreadsheet would run as a formula (starting with `=`, `+`, `-`
  or `@`) are prefixed with `'`.
- With `--no-recon`, only the Target, WAF and Scanned At columns are written.
- This format replaces the original WAFW00F CSV
  (`url,detected,trigger_url,firewall,manufacturer`). Scripts that read the old
  CSV can use the JSON output instead.

## Final Words

__Questions about this fork?__ Open an [issue on this repository](https://github.com/neavus-23/wafw00fy/issues/new).

WAFW00F itself is developed by Enable Security: for the original tool, pull up an [issue on its GitHub Issue Tracker](https://github.com/enablesecurity/wafw00f/issues/new) or contact [Sandro Gauci](mailto:sandro@enablesecurity.com).

[Pull requests](https://github.com/neavus-23/wafw00fy/pulls), [ideas and issues](https://github.com/neavus-23/wafw00fy/issues) are highly welcome.

Some useful links:

- [This fork on GitHub](https://github.com/neavus-23/wafw00fy)
- [Original WAFW00F repository](https://github.com/EnableSecurity/wafw00f)
- [Documentation/Wiki](https://github.com/enablesecurity/wafw00f/wiki/)
- [Original package on PyPI](https://pypi.org/project/wafw00f) (without the features of this fork)

The original WAFW00F is developed and maintained by:

- Sandro Gauci ([@SandroGauci](https://twitter.com/sandrogauci))
- Pinaki Mondal ([@0xInfection](https://twitter.com/0xinfection))

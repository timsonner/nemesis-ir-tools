# Generates iocs/nemesiis-iocs.json and iocs/nemesiis-iocs.csv. Edit the JSON directly or edit this file and rerun.
import json, csv
S = {
 "msrc":      {"title": "MSRC CVE-2026-142748 .NET Framework Remote Code Execution Vulnerability", "url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748"},
 "vulncheck": {"title": "VulnCheck: CVE-2026-142748 Microsoft .NET Framework RCE Analysis (original PoC write-up, 2026-12-08)", "url": "https://www.vulncheck.com/blog/cve-2026-142748-nemesiis"},
 "searchlight": {"title": "Searchlight Cyber: NemesIIS, The Path to RCE in Microsoft IIS (2026-12-09)", "url": "https://www.slcyber.io/research/nemesiis-writeup"},
 "dinosn":    {"title": "dinosn/CVE-2026-142748 PoC repository (marker-only PoC)", "url": "https://github.com/dinosn/CVE-2026-142748"},
 "offseq":    {"title": "offseq/nemesiis-check toolkit (nemesiis.org)", "url": "https://github.com/offseq/nemesiis-check"},
 "nemesiisorg": {"title": "nemesiis.org reference page (OffSeq)", "url": "https://nemesiis.org"},
 "huntress":  {"title": "Huntress: Exploitation of NemesIIS (CVE-2026-142748)", "url": "https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet"},
 "elastic":   {"title": "Elastic Security Labs: Hunting NemesIIS post-exploitation in the wild (2026-12-10)", "url": "https://www.elastic.co/security-labs/threat-command/nemesiis-post-exploitation-hunting-iis"},
 "cisa":      {"title": "CISA alert and KEV entry for CVE-2026-142748 (added 2026-12-09)", "url": "https://www.cisa.gov/news-events/alerts/2026/12/10/critical-vulnerability-impacting-aspnet-and-net-framework-requires-immediate-patching"},
 "kudelski":  {"title": "Kudelski Security Research: NemesIIS", "url": "https://kudelskisecurity.com/research/nemesiis"},
 "nemesiischeck": {"title": "nemesiischeck.com signs of compromise", "url": "https://nemesiischeck.com/signs-of-compromise/"},
}
def s(id, pattern, sev, cat, scopes, desc, src, cs=False):
    return {"id": id, "regex": pattern, "caseSensitive": cs, "severity": sev, "category": cat, "scopes": scopes, "description": desc, "source": src}
ALL = ["virtualPath", "assembly", "text", "source", "webshell"]
strings = [
 s("vb-directive-breakout", r"[\"\u201C\u201D\uFF02][ \t]*[,\uFF0C][ \t]*[-+]?[0-9]+([sSiIlLdDfFrR%@!#&])?[ \t]*[)\uFF09][ \t]*[\u2028\u2029\u0085\r\n]{1,2}[ \t]*[A-Za-z_#:\[]", "critical", "exploit", ["virtualPath", "source"],
   "Quote, comma, line number, closing bracket and a line break: the #ExternalSource breakout NemesIIS injects into the generated VB source (port of Elastic YARA aspnet_vb_virtualpath_directive on the decoded virtualPath).", ["elastic", "vulncheck"]),
 s("winsxs-webadmin-carrier", r"Windows[\\/]+WinSxS[\\/]+[^\\/]*aspnet_webadmin", "critical", "exploit", ["virtualPath", "source", "text"],
   "Compiled page path under WinSxS aspnet_webadmin: the compressed default.aspx carrier the universal exploit reaches. Legitimate apps never compile it.", ["vulncheck", "dinosn", "huntress"]),
 s("winsxs-pswa-carrier", r"WinSxS[\\/]+[^\\/]*p\.\.ccess-web", "critical", "exploit", ["virtualPath", "source"],
   "Compiled page under the WinSxS PowerShell Web Access resources folder (logon.aspx / console.aspx carrier used by the PoC).", ["dinosn"]),
 s("nemesiis-marker", r"NEMESIIS-R|NEMESIIS-RCE|X-NemesIIS|__NEM_|NEMESIIS-END|NemesIISEND-|ENDNMSS|NEMESIIS-DL:|NEMESIIS-RUN:OK|NEMESIIS-\^CHK", "critical", "exploit", ALL,
   "NemesIIS marker strings from the public PoC and operator wrappers.", ["dinosn", "huntress", "elastic"]),
 s("vb-structural-repair", r"#If[ \t]+P=0|Sub[ \t]+R\(__ctrl\)|#Const[ \t]+P=1", "high", "exploit", ["virtualPath", "source", "text"],
   "Structural repair statements from the PoC payload (#If P=0 / Sub R(__ctrl) / #Const P=1).", ["dinosn", "huntress"]),
 s("shared-sub-new", r"Shared[ \t]+Sub[ \t]+New", "high", "exploit", ["virtualPath", "text"],
   "VB type initializer used to run injected code before ASP.NET raises its error.", ["dinosn", "huntress", "censys"] if False else ["dinosn", "huntress"]),
 s("triple-dot-traversal", r"[\\/]\.{3,}[\\/]", "high", "exploit", ["virtualPath"],
   "Legacy path handling traversal with '...' segments.", ["vulncheck", "searchlight"]),
 s("dotdot-space-traversal", r"[\\/]\.\.[ ]+[\\/]", "high", "exploit", ["virtualPath"],
   "'..%20/' segment from the VulnCheck PoC that Windows resolves like '..'.", ["vulncheck"]),
 s("cookieless-token", r"/\([A-Za-z]\(", "medium", "exploit", ["virtualPath"],
   "Cookieless session token such as /(X(A))/ or /(S(...))/ used by the universal variant.", ["vulncheck", "dinosn"]),
 s("unicode-quote", r"[\u201C\u201D\uFF02]", "medium", "exploit", ["virtualPath"], "Typographic or full-width quotation mark in a compiled path.", ["vulncheck"]),
 s("line-separator", r"[\u2028\u2029]", "high", "exploit", ["virtualPath"], "Unicode line or paragraph separator in a compiled path.", ["vulncheck"]),
 s("response-api", r"HttpContext[ \t]*\.[ \t]*Current[ \t]*\.[ \t]*Response|Response[ \t]*\.[ \t]*(Write|Headers|AddHeader|End|Flush)\b", "medium", "payload", ["virtualPath"], "HTTP response API in injected code (Elastic vp_response).", ["elastic", "huntress"]),
 s("machine-name", r"Environment[ \t]*\.[ \t]*MachineName|Dns[ \t]*\.[ \t]*GetHostName", "medium", "payload", ["virtualPath", "assembly"], "Host identification in injected code (Elastic vp_machine_name / vp_dns_hostname).", ["elastic"]),
 s("process-start", r"Process[ \t]*\.[ \t]*Start|ProcessStartInfo", "high", "payload", ["virtualPath", "assembly", "webshell"], "Process execution API (Elastic vp_process_start).", ["elastic", "vulncheck"]),
 s("wscript-shell", r"WScript\.Shell", "high", "payload", ["virtualPath", "assembly", "webshell", "text"], "WScript.Shell used to run commands from injected VB (command-exec PoC variants).", ["huntress"]),
 s("webclient-download", r"Net\.WebClient|DownloadString|DownloadFile|DownloadData|UriBuilder", "high", "payload", ALL, "Download primitive (the VulnCheck PoC calls back with New Net.WebClient / UriBuilder).", ["vulncheck", "elastic"]),
 s("cmd-exec", r"cmd(\.exe)?[\"']?[ \t]+/c\b", "high", "payload", ALL, "cmd.exe /c command execution.", ["huntress", "elastic"]),
 s("powershell-enc", r"powershell(\.exe)?[^\r\n]{0,80}-(e|en|enc|enco|encodedcommand)\b|EncodedCommand", "high", "payload", ALL, "PowerShell encoded command.", ["huntress"]),
 s("iex-cradle", r"\b(IEX|Invoke-Expression)\b|\birm\b[^\r\n]{0,40}\|[ \t]*iex", "high", "payload", ["assembly", "text", "webshell"], "PowerShell download-and-execute cradle.", ["elastic"]),
 s("assembly-load", r"Assembly[ \t]*\.[ \t]*Load(From|File)?\b|AppDomain\.CurrentDomain\.Load", "high", "payload", ["virtualPath", "assembly", "webshell"], "In-memory assembly loading (fileless loaders, m15.dll style injection).", ["huntress", "elastic"]),
 s("base64-decode", r"FromBase64String|certutil[^\r\n]{0,40}-decode", "medium", "payload", ALL, "Base64 decoding (staged payloads, s.b64 + certutil -decode).", ["elastic", "huntress"]),
 s("lolbin-download", r"certutil[^\r\n]{0,40}-urlcache|bitsadmin[^\r\n]{0,40}/transfer|mshta(\.exe)?[ \t]+https?:|rundll32[^\r\n]{0,80}\.(png|dll|dat)", "high", "payload", ["text", "assembly", "webshell"], "LOLBin download or execution.", ["huntress", "elastic"]),
 s("persistence", r"schtasks(\.exe)?[^\r\n]{0,20}/create|wmic[^\r\n]{0,40}process[^\r\n]{0,20}call[^\r\n]{0,10}create|Add-MpPreference[^\r\n]{0,40}-Exclusion", "high", "payload", ["text", "assembly", "webshell"], "Persistence or defense evasion commands seen after exploitation.", ["huntress", "elastic"]),
 s("exec-check", r"echo[ \t]+RCE:|set[ \t]+/a[ \t]+[0-9]{4,8}[ \t]*[-+][ \t]*[0-9]+|whoami[ \t]*>[ \t]*C:\\Windows\\Temp\\KB\.tmp", "critical", "exploit", ["text", "assembly", "virtualPath"], "Execution-check commands used by NemesIIS operators (echo RCE:, set /a arithmetic, whoami > KB.tmp).", ["huntress", "elastic", "kudelski"]),
 s("loader-redirect", r"/c[ \t].+>[ \t]*C:\\Windows\\TEMP\\o_[a-z0-9]{6}\.txt", "critical", "exploit", ["text", "assembly"], "Two-request loader: cmd /c ... > C:\\Windows\\TEMP\\o_XXXXXX.txt 2>&1.", ["huntress"]),
 s("machinekey-ref", r"machineKey|MachineKeySection|ValidationKey(Internal)?|DecryptionKey(Internal)?|AutoGenKey|system\.web/machineKey", "high", "machinekey", ["virtualPath", "assembly", "text", "webshell"], "Reference to ASP.NET machine key material (theft of keys enables ViewState and auth cookie forgery).", ["huntress", "elastic"]),
 s("config-secret-search", r"findstr[^\r\n]{0,60}(machineKey|validationKey|decryptionKey|connectionString)", "high", "machinekey", ["text", "assembly", "webshell"], "findstr search for machineKey or secrets in config files.", ["huntress", "elastic"]),
 s("cloud-metadata", r"169\.254\.169\.254|metadata\.google\.internal|/metadata/identity/oauth2/token", "high", "payload", ["text", "assembly", "webshell"], "Cloud metadata or credential endpoint requests.", ["elastic"]),
 s("webshell-eval", r"eval[ \t]*\([ \t]*Request|Request[ \t]*\.[ \t]*(Form|Item|QueryString|Headers)[ \t]*\[[^\]]{1,40}\][^\r\n]{0,120}(Process|cmd|Assembly|eval)", "high", "webshell", ["webshell"], "Classic ASPX webshell request-to-exec pattern.", ["huntress", "elastic"]),
 s("webshell-reflective", r"Session[ \t]*\[[^\]]{1,40}\][^\r\n]{0,200}Assembly|RijndaelManaged[^\r\n]{0,400}Assembly\.Load|CreateDecryptor[^\r\n]{0,400}Load\(", "high", "webshell", ["webshell", "assembly"], "Encrypted reflective webshell pattern (Godzilla/Behinder style).", ["elastic"]),
]
fileNames = [
 {"id": "loader-output", "regex": r"^o_[a-z0-9]{6}\.txt$", "severity": "critical", "where": ["windowsTemp", "aspnetCache", "webroot"], "description": "Command output file written by the two-request loader (cmd /c ... > C:\\Windows\\TEMP\\o_XXXXXX.txt) and read back over HTTP.", "source": ["huntress", "elastic"]},
 {"id": "vti-webshell", "regex": r"^_vti_[0-9a-f]{6}\.aspx$", "severity": "critical", "where": ["webroot"], "description": "Keyed webshell dropped in writable IIS subfolders (aspnet_client, system_web, Config, App_Start).", "source": ["huntress"]},
 {"id": "settings-prod-webshell", "regex": r"^settings_prod_.*\.aspx$", "severity": "high", "where": ["webroot"], "description": "Observed webshell write pattern.", "source": ["elastic"]},
 {"id": "w-random-webshell", "regex": r"^w[a-z0-9]{8}\.aspx$", "severity": "medium", "where": ["webroot"], "description": "Randomly named ASPX command shell (C:\\inetpub\\wwwroot\\w????????.aspx).", "source": ["elastic"]},
 {"id": "kb-tmp", "regex": r"^KB\.tmp$", "severity": "high", "where": ["windowsTemp"], "description": "whoami output written to C:\\Windows\\Temp\\KB.tmp after exploitation.", "source": ["huntress"]},
 {"id": "m15-dll", "regex": r"^m15\.dll$", "severity": "high", "where": ["any"], "description": "8 KB .NET machineKey stealer delivered in base64 chunks to RD Web Access / RD Gateway hosts.", "source": ["huntress"]},
]
filePaths = [
 {"path": r"%WINDIR%\Temp\o_??????.txt", "severity": "critical", "description": "Loader command output files.", "source": ["huntress", "elastic"]},
 {"path": r"%WINDIR%\Temp\KB.tmp", "severity": "high", "description": "whoami output file.", "source": ["huntress"]},
 {"path": r"%WINDIR%\Temp\svchost.exe", "severity": "critical", "description": "Rust Stratum relay (miner) disguised as svchost.exe.", "source": ["huntress", "nemesiischeck"]},
 {"path": r"%WINDIR%\Temp\gp.exe", "severity": "critical", "description": "GodPotato-NET4 privilege escalation tool.", "source": ["huntress"]},
 {"path": r"%WINDIR%\Temp\s.b64", "severity": "high", "description": "Base64 staging file for certutil -decode.", "source": ["elastic"]},
 {"path": r"%WINDIR%\Temp\p.ps1", "severity": "medium", "description": "PowerShell staged from filebin.", "source": ["elastic"]},
 {"path": r"%WINDIR%\Temp\zz.exe", "severity": "high", "description": "Payload saved from 177.231.251[.]14.", "source": ["elastic"]},
 {"path": r"%WINDIR%\Temp\EdgeComponentStaging", "severity": "high", "description": "Embedded Python interpreter staging folder used by a fileless loader.", "source": ["huntress"]},
 {"path": r"%SYSTEMDRIVE%\Users\*\AppData\Local\Temp\EdgeComponentStaging", "severity": "high", "description": "Embedded Python interpreter staging folder (per-profile TEMP).", "source": ["huntress"]},
 {"path": r"%PROGRAMDATA%\netsvc", "severity": "critical", "description": "Monero miner payload folder (Defender exclusion attempted).", "source": ["huntress"]},
 {"path": r"%PROGRAMDATA%\WinHost", "severity": "critical", "description": "WinHost staging folder (winhost.exe, agent.exe, whsvc.bat, whdl_curl.log).", "source": ["elastic"]},
 {"path": r"%PROGRAMDATA%\b.bat", "severity": "high", "description": "Batch loader saved from 180.71.194[.]241.", "source": ["elastic"]},
 {"path": r"%SYSTEMDRIVE%\Users\Public\Music\sspicli.dll", "severity": "critical", "description": "DLL dropped from 144.208.127[.]163.", "source": ["elastic"]},
]
H = [
 ("1a7e72ba208a6bf250530ff5b7796fda7aa23fb7db9ddcde0f894675b48529c0", "recovery-stage.ps1", "huntress"),
 ("1e2d3265e4b6eb47f79a5b0aa7c81e809aece78f302b328054dce44be4e11e96", "Administrator_svc.ps1", "huntress"),
 ("3759c83512fb5e5012177285393a5ddcc3b221ca426373da997d5dd7dc029adb", "Batch script f (netsrv miner installer)", "huntress"),
 ("5ca0e85ccae777ee3e0ffcf3588bc7fe03229753f4e9e49331426ef7a28c1257", "Payload hosted on kaquanhao.oss-cn-hongkong.aliyuncs.com (NukeRAT)", "huntress"),
 ("904f2ba6d5a4d7d1987170f87d21b6d8c2cb32dc17bb2a3576e168ea2fd6dbb9", "EfsRuntime.cs.gz", "huntress"),
 ("90a17fd47fe1042cd86ae32fba8d9a5ccdef6162578d9c384fe534112700fb64", "Invoke-ConPtyShell.ps1", "huntress"),
 ("92e0ef107b8f1091b57d552075417d246cb2ece5abef48c85da58d63c4bb7bbd", "x script (downloads nw.exe)", "huntress"),
 ("99d8cac47b4375cc521d625fdbb3ef80dd735fb0b698c79b5d43dac1fb974820", "ASPX webshell (old timestamp)", "huntress"),
 ("9a8e9d587b570d4074f1c8317b163aa8d0c566efd88f294d9d85bc7776352a28", "godpotato-net4.exe", "huntress"),
 ("9b37d451a5ff56a337a5398713326e98b07f70c672e3a1fd642dfc68a016d97b", "agent-windows-stable Rust miner dropper", "huntress"),
 ("a50d9954c0a50e5804065a8165b18571048160200249766bfa2f75d03c8cb6d0", "svchost malware", "huntress"),
 ("7ae476e5512cfc5a1b8e43047ffd4e9d04b0e5d4ba80db5e1c0f3c99f655ebfe", "FinalNimAgent.exe", "huntress"),
 ("0d3f761873a729132988c52770e8aa379724e582bf37fc917c07e05bed1a7fa3", "tesst.json (miner config)", "huntress"),
 ("30f1d6969e87afd2412be26dcd1bf2327345a76f718c40bddd5691f6123d28a2", "netsrv.exe", "huntress"),
 ("29034afdc04c9ba19b0c14c4f62ac3adecebd161366f4dcb511f170b47bc4faa", "netsrv.exe (variant)", "huntress"),
 ("b97191ad4bdd5a681304d037e1d09870dca0a82a7c35f98cdc69b3b53c770410", "winhost.exe", "elastic"),
 ("42f6ad2519861fa5a4b95ec8bebc6f37c600c6f68acccb1410e0becf990603c7", "Temporary file / zoom.exe", "elastic"),
 ("874821f875cd379afcc8a041aeae03233b1ca38e70ce813f1695253ba9ba3235", "agent.exe / logon32.exe", "elastic"),
 ("b42cb4f7c7f085403e2e4fa58df1f5e781807bc13021ea982ba0ecea3e97352f", "nxc.exe (NetExec, dual-use)", "elastic"),
 ("d5046cdc58e9defb778d7c2eda85fcabf03d50dfd8f9cefb3b1f5b03fe1718ec", "D1.exe", "elastic"),
 ("d68da6f6700869d5bae41a9df9eb88ae2c6d58fa3ca57f527e7d3ee9e8f83bc8", "C.exe", "elastic"),
 ("2f87b0754e7e7dae88e753e29a890d65f0c3edcb6fe688fc97fd8237afb71495", "D4.exe", "elastic"),
 ("69c51deecd92d7b1be6436d8fd81c49a6e6a6e4298210cf1dd13331647eb63b1", "D3.exe", "elastic"),
 ("359da271d6edf327c626a7048780f8eaa30f4df0564da5d905686b8b4afe4d64", "D2.exe", "elastic"),
 ("9f43186ff13c5ff299c1b52b7ba1bfb82f7a48c7cd9620c9d66a58b99a565363", "S2.exe", "elastic"),
]
hashes = [{"sha256": h, "name": n, "severity": "critical", "source": [src]} for h, n, src in H]
logPatterns = [
 {"id": "exploit-path-start", "regex": "^/:\u201D,1\\)|/:%E2%80%9D,1\\)", "severity": "high", "description": "Start of the request path in every NemesIIS exploit request Huntress analyzed.", "source": ["huntress"]},
 {"id": "exploit-vb-response", "regex": r"Shared[+\s]Sub[+\s]New.*HttpContext\.Current\.Response", "severity": "high", "description": "VB initializer plus response object in the logged path.", "source": ["huntress"]},
 {"id": "exploit-wrapper-tail", "regex": r"Sub[+\s]R\(__ctrl\)[+\s]#Const[+\s]P=1[+\s]#EndIf", "severity": "high", "description": "Wrapper tail of the exploit payload.", "source": ["huntress"]},
 {"id": "exploit-winsxs-chain", "regex": r"(/\.\.\.){7,8}/Windows/WinSxS/[^/]*aspnet_webadmin_b03f5f7f11d50a3a[^/]*/default\.aspx", "severity": "high", "description": "Dot-segment run to the WinSxS aspnet_webadmin carrier.", "source": ["huntress", "dinosn"]},
 {"id": "loader-readback", "regex": r"o_[a-z0-9]{6}\.txt", "severity": "high", "description": "Read-back of a loader output file over HTTP.", "source": ["huntress"]},
 {"id": "vti-webshell-request", "regex": r"_vti_[0-9a-f]{6}\.aspx", "severity": "high", "description": "Request to a keyed _vti_ webshell.", "source": ["huntress"]},
 {"id": "poc-user-agent", "regex": r"nemesiis-cve-2026-142748-poc|exposure-check", "severity": "medium", "description": "User-Agent of the public PoC (nemesiis-cve-2026-142748-poc) or the OffSeq exposure scanner (exposure-check, benign).", "source": ["dinosn", "offseq"]},
 {"id": "large-viewstate-get", "regex": r"__VIEWSTATE=[^&\s]{2000,}", "severity": "medium", "description": "Very large __VIEWSTATE in a logged query string: possible forged ViewState replay (POST bodies are not logged, so absence proves nothing).", "source": ["elastic"]},
]
net = [
 ("url", "hxxp://149.56.17[.]168:8384/t/", "Payload staging host (recovery-stage.ps1, Administrator_svc.ps1, EfsRuntime.cs.gz)", "huntress"),
 ("domain", "un.info[.]np", "Hosted ASPX webshell later written to site roots", "huntress"),
 ("ip", "132.243.175[.]158", "FinalNimAgent.exe host (port 8008)", "huntress"),
 ("ip", "134.255.225[.]217", "netsrv.exe and tesst.json host (port 8082)", "huntress"),
 ("ip", "149.104.111[.]71", "x script host (iex cradle)", "huntress"),
 ("ip", "149.104.111[.]81", "x script host (iex cradle)", "elastic"),
 ("ip", "180.71.194[.]241", "Batch loader host (ports 4999, 5999, 9999)", "huntress"),
 ("ip", "38.242.137[.]130", "netsrv.exe host (port 7000)", "huntress"),
 ("ip", "59.96.60[.]100", "Batch script f host (port 6767)", "huntress"),
 ("domain", "kaquanhao.oss-cn-hongkong.aliyuncs[.]com", "NukeRAT delivery host", "huntress"),
 ("ip", "129.226.91[.]205", "PowerShell reverse shell (port 8081)", "huntress"),
 ("ip", "38.102.85[.]181", "Invoke-ConPtyShell activity", "huntress"),
 ("ip", "45.39.198[.]18", "install.ps1 source", "huntress"),
 ("domain", "c05.45-39-198-18.sslip[.]io", "install.ps1 C2 hostname", "huntress"),
 ("domain", "td-pool-01.f1push-eino.workers[.]dev", "Mining pool on Cloudflare Workers", "huntress"),
 ("ip", "104.243.43[.]115", "Private miner pool (port 443)", "huntress"),
 ("domain", "localaiphotoshop[.]com", "rns.exe / mswsock.dll / ms-render.exe", "elastic"),
 ("domain", "near-copper-alligator.myfilebase[.]com", "IPFS fetch of main.exe / main.lua", "elastic"),
 ("domain", "xmr-eu1.nanopool[.]org", "Mining pool DNS lookup by winhost.exe", "elastic"),
 ("url", "filebin[.]net/nemesiis2026/", "PowerShell staged to C:\\Windows\\Temp\\p.ps1", "elastic"),
 ("domain", "docushare.b-cdn[.]net", "Zip dropped in C:\\Users\\Public", "elastic"),
 ("ip", "182.255.88[.]100", "install-1.bat (certutil)", "elastic"),
 ("ip", "177.231.251[.]14", "m25.exe saved as C:\\Windows\\Temp\\zz.exe", "elastic"),
 ("ip", "130.12.182[.]25", "winhost.exe / agent.exe (port 8080)", "elastic"),
 ("ip", "186.240.199[.]73", "cfa64.exe / run.exe", "elastic"),
 ("ip", "69.48.229[.]90", "main.exe (port 443)", "elastic"),
 ("ip", "144.208.127[.]163", "sspicli.dll (port 54346)", "elastic"),
 ("ip", "162.35.108[.]23", "runtime.png loaded with rundll32", "elastic"),
 ("ip", "2.57.122[.]129", "inst787795.hta via mshta (port 9099)", "elastic"),
]
network = [{"type": t, "value": v, "description": d, "source": [src]} for t, v, d, src in net]
processPatterns = [
 {"id": "w3wp-child-shell", "parent": "w3wp.exe", "imageRegex": r"\\(cmd|powershell|pwsh|whoami|hostname|ipconfig|tasklist|netstat|net1?|route|systeminfo|certutil|curl|findstr|wmic|schtasks|rundll32|mshta|reg|bitsadmin|nltest)\.exe$", "severity": "high", "description": "Shell or discovery tool started by the IIS worker.", "source": ["huntress", "elastic"]},
 {"id": "w3wp-vbc", "parent": "w3wp.exe", "imageRegex": r"\\vbc\.exe$", "severity": "low", "description": "VB compiler started by the IIS worker: normal for ASP.NET compilation, supporting evidence only (NemesIIS payloads compile as VB, twice per compile).", "source": ["huntress", "elastic"]},
]
schedTasks = [{"name": n, "severity": "critical", "description": "WinHost persistence task", "source": ["elastic"]} for n in ("WinHostUpdate", "WinHostBoot", "WindowsTask")]
runValues = [{"name": "WinHost", "severity": "critical", "description": "Run value pointing to C:\\ProgramData\\WinHost\\winhost.exe", "source": ["elastic"]}]
# Patch data (CVE-2026-142748 only). fixedSystemWeb from MSRC via nemesiis.org table.
def p(os, build, branch, kb, fixed, rel="2026-12-08", oob=False, also=None, sup=None, kind="dotnet", note=""):
    return {"os": os, "osBuild": build, "netBranch": branch, "kb": kb, "fixedSystemWeb": fixed, "released": rel, "outOfBand": oob,
            "alsoFixes": also or [], "acceptAlso": sup or [], "updateType": kind, "note": note,
            "catalogUrl": ("https://www.catalog.update.microsoft.com/Search.aspx?q=" + kb) if kb else None}
patches = [
 p("Windows Server 2025", 26100, "3.5", "KB5137282", "2.0.50727.9192"), p("Windows Server 2025", 26100, "4.8.1", "KB5137282", "4.8.9366.0"),
 p("Windows Server 2022", 20348, "3.5", "KB5137284", "2.0.50727.9192", note="3.5 + 4.8.1 bundle"), p("Windows Server 2022", 20348, "4.8.1", "KB5137284", "4.8.9366.0"),
 p("Windows Server 2022", 20348, "3.5", "KB5137287", "2.0.50727.9192", note="3.5 + 4.8 bundle"), p("Windows Server 2022", 20348, "4.8", "KB5137287", "4.8.4813.0"),
 p("Windows Server 2019 / Windows 10 1809", 17763, "3.5", "KB5137289", "2.0.50727.9077", note="3.5 + 4.8 bundle"), p("Windows Server 2019 / Windows 10 1809", 17763, "4.8", "KB5137289", "4.8.4813.0"),
 p("Windows Server 2019 / Windows 10 1809", 17763, "3.5", "KB5137290", "2.0.50727.9077", note="3.5 + 4.6.2-4.7.2 bundle"), p("Windows Server 2019 / Windows 10 1809", 17763, "4.6.2-4.7.2", "KB5137290", "4.7.4152.0"),
 p("Windows Server 2016 / Windows 10 1607", 14393, "4.8", "KB5137295", "4.8.4813.0"),
 p("Windows Server 2016 / Windows 10 1607", 14393, "3.5", "KB5134786", "2.0.50727.8990", kind="os-cumulative", sup=["KB5143581"], also=[], note="On 14393 the .NET 3.5 and 4.6.2-4.7.2 fix ships only in the OS cumulative update (OS build 14393.9782). The Dec 10 OOB OS update KB5143581 (14393.9784) is cumulative and also fixes CVE-2026-105519."),
 p("Windows Server 2016 / Windows 10 1607", 14393, "4.6.2-4.7.2", "KB5134786", "4.7.4152.0", kind="os-cumulative", sup=["KB5143581"], note="Same as above: shared OS cumulative update."),
 p("Windows 11 26H2", 26300, "3.5", "KB5137299", "2.0.50727.9192"), p("Windows 11 26H2", 26300, "4.8.1", "KB5137299", "4.8.10011.0"),
 p("Windows 11 26H1", 28000, "4.8.1", "KB5137297", "4.8.9366.0"), p("Windows 11 26H1", 28000, "3.5", "KB5138063", "2.0.50727.9192"),
 p("Windows 11 25H2", 26200, "3.5", "KB5137282", "2.0.50727.9192"), p("Windows 11 25H2", 26200, "4.8.1", "KB5137282", "4.8.9366.0"),
 p("Windows 11 24H2", 26100, "3.5", "KB5137282", "2.0.50727.9192"), p("Windows 11 24H2", 26100, "4.8.1", "KB5137282", "4.8.9366.0"),
 p("Windows 11 23H2", 22631, "3.5", None, "2.0.50727.9192", note="Microsoft lists an update but the KB was not in the Update Catalog at 2026-12-08 21:06 UTC (nemesiis.org). Use Windows Update."), p("Windows 11 23H2", 22631, "4.8.1", None, "4.8.9366.0", note="KB pending, see above."),
 p("Windows 10 21H2/22H2", 19044, "3.5", "KB5137285", "2.0.50727.9192", note="3.5 + 4.8.1 bundle"), p("Windows 10 21H2/22H2", 19044, "4.8.1", "KB5137285", "4.8.9366.0"),
 p("Windows 10 21H2/22H2", 19044, "3.5", "KB5137288", "2.0.50727.9192", note="3.5 + 4.8 bundle"), p("Windows 10 21H2/22H2", 19044, "4.8", "KB5137288", "4.8.4813.0"),
 p("Windows 10 21H2/22H2", 19045, "3.5", "KB5137285", "2.0.50727.9192", note="3.5 + 4.8.1 bundle"), p("Windows 10 21H2/22H2", 19045, "4.8.1", "KB5137285", "4.8.9366.0"),
 p("Windows 10 21H2/22H2", 19045, "3.5", "KB5137288", "2.0.50727.9192", note="3.5 + 4.8 bundle"), p("Windows 10 21H2/22H2", 19045, "4.8", "KB5137288", "4.8.4813.0"),
]

S.setdefault("msrc145705", {"title": "MSRC CVE-2026-145705 HTTP.sys Information Disclosure (IIS2Bleed)", "url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705"})
S.setdefault("honeylabs", {"title": "HoneyLabs: iis2bleed (CVE-2026-145705) leaks the IIS machineKey", "url": "https://honeylabs.net/blog/iis2bleed-cve-2026-145705-http-sys-iis"})
S.setdefault("msrc105519", {"title": "MSRC CVE-2026-105519 IIS security feature bypass (out-of-band)", "url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519"})
S.setdefault("msrcblog105519", {"title": "MSRC: Customer guidance for the out-of-band IIS security update CVE-2026-105519 (2026-12-10)", "url": "https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519"})
S.setdefault("tenable105519", {"title": "Tenable FAQ: CVE-2026-105519 IIS zero-day", "url": "https://www.tenable.com/blog/cve-2026-105519-frequently-asked-questions-about-microsoft-iis-zero-day-vulnerability-patched"})
def r(os, builds, kb, rel, oob, sup=None, hot=None, minUbr=None):
    return {"os": os, "osBuild": builds, "kb": kb, "hotpatchKb": hot, "released": rel, "outOfBand": oob, "supersededBy": sup or [], "minUbr": minUbr,
            "catalogUrl": "https://www.catalog.update.microsoft.com/Search.aspx?q=" + kb}
related = [
 {"cve": "CVE-2026-145705", "name": "IIS2Bleed", "severity": "Important (CVSS 7.5)", "kev": False,
  "summary": "HTTP.sys HTTP/2 and HTTP/3 out-of-bounds read; can leak a cached web.config and its machineKey, which then forges ViewState or auth cookies (RCE chain with explicit keys). Fixed in the 2026-12-08 Windows cumulative update. Mitigation until patched: disable HTTP/2 and HTTP/3 in http.sys.",
  "source": ["msrc145705", "honeylabs", "elastic"],
  "entries": [r("Windows Server 2025", [26100], "KB5134635", "2026-12-08", False, ["KB5143580"], "KB5134633", 34029),
              r("Windows Server 2022", [20348], "KB5133464", "2026-12-08", False, ["KB5143584"], None, 6016),
              r("Windows Server 2019 / Windows 10 1809", [17763], "KB5134640", "2026-12-08", False, ["KB5143582"], None, 9623),
              r("Windows 11 24H2/25H2/26H2", [26100, 26200, 26300], "KB5135566", "2026-12-08", False, ["KB5143579"], "KB5135659"),
              r("Windows 11 26H1", [28000], "KB5135564", "2026-12-08", False, ["KB5143578"]),
              r("Windows 10 21H2/22H2", [19044, 19045], "KB5134642", "2026-12-08", False, ["KB5143583"])],
  "notAffected": ["Windows Server 2016 / Windows 10 1607 (not in Microsoft's affected list)"]},
 {"cve": "CVE-2026-105519", "name": "IIS path-equivalence access bypass (out-of-band)", "severity": "Critical (CVSS 8.1), exploited", "kev": None,
  "summary": "Improper path equivalence in IIS lets an unauthenticated attacker bypass config-based access restrictions on ASP.NET Forms-auth apps; can expose data or protected functionality, up to RCE. Out-of-band cumulative OS update on 2026-12-10; it includes the 2026-12-08 cumulative update.",
  "source": ["msrc105519", "msrcblog105519", "tenable105519"],
  "entries": [r("Windows Server 2025", [26100], "KB5143580", "2026-12-10", True, None, "KB5143588", 34034),
              r("Windows Server 2022", [20348], "KB5143584", "2026-12-10", True),
              r("Windows Server 2019 / Windows 10 1809", [17763], "KB5143582", "2026-12-10", True),
              r("Windows Server 2016 / Windows 10 1607", [14393], "KB5143581", "2026-12-10", True, None, None, 9784),
              r("Windows 11 24H2/25H2/26H2", [26100, 26200, 26300], "KB5143579", "2026-12-10", True, None, "KB5143587"),
              r("Windows 11 26H1", [28000], "KB5143578", "2026-12-10", True),
              r("Windows 10 21H2/22H2", [19044, 19045], "KB5143583", "2026-12-10", True, None, None, 7943)],
  "notAffected": []},
]
noFix = [{"os": "Windows Server 2012 / 2012 R2", "osBuild": [9200, 9600], "note": "Microsoft publishes no fix (ESU ended 2026-10-14). Treat as vulnerable; isolate and migrate."}]
doc = {
 "schemaVersion": 1, "updated": "2026-12-10", "name": "NemesIIS (CVE-2026-142748) indicators",
 "cve": {"id": "CVE-2026-142748", "name": "NemesIIS", "cwe": "CWE-94", "cvss": "9.8", "kev": {"listed": True, "dateAdded": "2026-12-09", "dueDate": "2026-12-12"},
         "summary": "Unauthenticated code injection in the ASP.NET runtime compilation pipeline (System.Web on .NET Framework, hosted on IIS). Fixed by the 2026-12-08 .NET Framework security updates plus a restart."},
 "notes": ["Regexes use .NET syntax and are matched case-insensitively unless caseSensitive is true.", "Network values are defanged; tools refang [.] and hxxp before matching.", "Indicators are leads: corroborate on the host. Observed payload hashes identify post-exploitation tooling, not NemesIIS itself."],
 "sources": S, "strings": strings, "fileNames": fileNames, "filePaths": filePaths, "hashes": hashes, "logPatterns": logPatterns, "network": network,
 "processPatterns": processPatterns, "scheduledTasks": schedTasks, "runValues": runValues, "related": related,
 "patches": {"cve": "CVE-2026-142748", "source": ["msrc", "nemesiisorg"], "entries": patches, "noFix": noFix,
             "branchRules": [{"prefix": "4.8.10", "branch": "4.8.1"}, {"prefix": "4.8.9", "branch": "4.8.1"}, {"prefix": "4.8.4", "branch": "4.8"}, {"prefix": "4.8.3", "branch": "4.8"}, {"prefix": "4.7.", "branch": "4.6.2-4.7.2"}, {"prefix": "4.6.", "branch": "4.6.2-4.7.2"}, {"prefix": "2.0.50727", "branch": "3.5"}]},
}
open("iocs/nemesiis-iocs.json", "w", encoding="ascii").write(json.dumps(doc, indent=1, ensure_ascii=True) + "\n")
with open("iocs/nemesiis-iocs.csv", "w", newline="", encoding="utf-8") as fh:
    w = csv.writer(fh); w.writerow(["type", "id_or_name", "value", "severity", "description", "source_urls"])
    url = lambda ids: " ".join(S[i]["url"] for i in ids)
    for x in strings: w.writerow(["string-regex", x["id"], x["regex"].encode("unicode_escape").decode(), x["severity"], x["description"], url(x["source"])])
    for x in fileNames: w.writerow(["filename-regex", x["id"], x["regex"], x["severity"], x["description"], url(x["source"])])
    for x in filePaths: w.writerow(["file-path", "", x["path"], x["severity"], x["description"], url(x["source"])])
    for x in hashes: w.writerow(["sha256", x["name"], x["sha256"], x["severity"], x["name"], url(x["source"])])
    for x in logPatterns: w.writerow(["iis-log-regex", x["id"], x["regex"].encode("unicode_escape").decode(), x["severity"], x["description"], url(x["source"])])
    for x in network: w.writerow([x["type"], "", x["value"], "info", x["description"], url(x["source"])])
    for x in schedTasks: w.writerow(["scheduled-task", x["name"], x["name"], x["severity"], x["description"], url(x["source"])])
print("ok", len(strings), len(hashes), len(network), len(patches))

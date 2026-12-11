#!/usr/bin/env python3
"""Builds the synthetic test fixtures under samples/. Inert: no executable payloads, only marker strings."""
import base64, os, shutil
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "samples")
R = os.path.normpath(R)
for d in ("clean", "suspicious", "compromised", "unicode", "logs", "config"):
    shutil.rmtree(os.path.join(R, d), ignore_errors=True)
def w(rel, data):
    p = os.path.join(R, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as fh:
        fh.write(data if isinstance(data, bytes) else data.encode("utf-8"))
def compiled(vp, asm, typ="ASP.default_aspx"):
    return ('<?xml version="1.0" encoding="utf-8"?>\r\n<preserve resultType="3" virtualPath="%s" hash="fffffff8a1b2c3d4" filehash="3a4b5c6d7e8f9a0b" flags="110000" assembly="%s" type="%s">\r\n'
            '    <filedeps>\r\n        <filedep name="/default.aspx" />\r\n    </filedeps>\r\n</preserve>\r\n') % (vp, asm, typ)
def fake_pe(strings_ascii, strings_utf16):
    b = bytearray(b"MZ" + b"\x90\x00" * 30 + b"PE\x00\x00" + b"\x00" * 64)
    for s in strings_ascii: b += b"\x00\x00" + s.encode("ascii") + b"\x00\x00"
    for s in strings_utf16: b += b"\x00\x00" + s.encode("utf-16-le") + b"\x00\x00"
    return bytes(b + b"\x00" * 128)
T = "Temporary ASP.NET Files/root/1a2b3c4d/5e6f7a8b"
# clean: one normal page
w("clean/" + T + "/default.aspx.cdcab7d2.compiled", compiled("/default.aspx", "App_Web_kq1x0dzl"))
w("clean/" + T + "/App_Web_kq1x0dzl.dll", fake_pe(["System.Web.UI.Page", "ASP.default_aspx", "FrameworkInitialize"], ["Hello from the default page", "Welcome"]))
w("clean/" + T + "/hash/hash.web", "fffffff8a1b2c3d4")
w("clean/" + T + "/preStartInitList.web", "")
# suspicious: unexpected txt, malformed and empty .compiled
w("suspicious/" + T + "/notes.txt", "operator scratch file left in the compilation cache\r\n")
w("suspicious/" + T + "/broken.aspx.1234abcd.compiled", '<?xml version="1.0"?><preserve resultType="3" virtualPath="/broken.aspx" assembly="App_Web_broken" <filedeps>')
w("suspicious/" + T + "/empty.aspx.99999999.compiled", "")
w("suspicious/" + T + "/default.aspx.cdcab7d2.compiled", compiled("/default.aspx", "App_Web_kq1x0dzl"))
# compromised: WinSxS carrier with the #ExternalSource breakout, marker assembly, loader output file
vp = ("/:&#x201D;,1)&#xD;&#xA;Shared Sub New():System.Web.HttpContext.Current.Response.Write(&quot;NEMESIIS-RCE&quot;):End Sub&#xD;&#xA;"
      "#ExternalSource(&quot;x&quot;,1)/.../.../.../.../.../.../.../Windows/WinSxS/amd64_microsoft-windows-aspnet_webadmin_b03f5f7f11d50a3a_10.0.20348.1_none/default.aspx")
w("compromised/" + T + "/default.aspx.0b3e9f11.compiled", compiled(vp, "App_Web_nmss0001"))
cradle = base64.b64encode("cmd.exe /c whoami > C:\\Windows\\TEMP\\o_ab12cd.txt".encode("utf-16-le")).decode()
w("compromised/" + T + "/App_Web_nmss0001.dll", fake_pe(["ASP.default_aspx", "System.Diagnostics.Process", "NEMESIIS-RCE"], ["NEMESIIS-RCE", "cmd.exe /c whoami", cradle]))
w("compromised/" + T + "/o_ab12cd.txt", "nt authority\\system\r\n")
# unicode path (non-ASCII folders and file names)
U = "unicode/Tempor\u00e4re ASP.NET Dateien \u2013 \u6d4b\u8bd5/root/aa/bb"
w(U + "/caf\u00e9.aspx.11223344.compiled", compiled("/caf\u00e9/men\u00fc.aspx", "App_Web_unic0de1"))
w(U + "/App_Web_unic0de1.dll", fake_pe(["ASP.cafe_aspx"], ["Men\u00fc"]))
# config with an explicit machine key (fake values; tests assert they never appear in output)
w("config/site/web.config", '<?xml version="1.0"?>\r\n<configuration>\r\n  <system.web>\r\n    <compilation debug="false" targetFramework="4.8" />\r\n'
  '    <machineKey validationKey="0FEEDFACECAFEBEEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDE1" '
  'decryptionKey="D3C0DED3C0DED3C0DE0123456789ABCDEF0123456789ABCDEF" validation="HMACSHA256" decryption="AES" />\r\n  </system.web>\r\n</configuration>\r\n')
w("config/auto/web.config", '<?xml version="1.0"?>\r\n<configuration><system.web><machineKey validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate,IsolateApps" /></system.web></configuration>\r\n')
# logs: upstream fixtures (MIT, offseq/nemesiis-check) for an attack and a benign day
src = os.path.join(R, "..", "ref", "nemesiis-check", "tests", "hunter", "fixtures")
if os.path.isdir(src):
    for n in ("w3c_lab.log", "benign.log", "httperr_2025.log"):
        shutil.copy(os.path.join(src, n), os.path.join(R, "logs", n) if os.path.isdir(os.path.join(R, "logs")) else (os.makedirs(os.path.join(R, "logs"), exist_ok=True) or os.path.join(R, "logs", n)))
print("samples written to", R)

#!/usr/bin/env python3
"""Source checks for the readonly gate app. Exits non-zero on any failure."""
import pathlib, re, sys, xml.etree.ElementTree as ET
root = pathlib.Path(__file__).resolve().parents[2]
fails = []
def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond: fails.append(name)
def read(p): return (root / p).read_text(errors="replace")
manifest = read("app/src/main/AndroidManifest.xml")
check("manifest parses as XML", True)
try: ET.fromstring(manifest)
except Exception as e: check("manifest parses as XML (%s)" % e, False)
check("manifest has NO uses-permission element", "<uses-permission" not in manifest)
check("manifest queries kernelsu manager package", 'android:name="me.weishu.kernelsu"' in manifest)
layout = read("app/src/main/res/layout/activity_main.xml")
try: ET.fromstring(layout); check("layout parses as XML", True)
except Exception as e: check("layout parses as XML (%s)" % e, False)
check("try-root button disabled in layout", 'android:enabled="false"' in layout)
check("try-root button labeled DISABLED", "DISABLED" in layout)
logic = read("app/src/main/java/com/ahmad/dzl1gate/GateLogic.java")
for needle in ["SM-A075F", "A075FXXS8DZL1",
               "6.12.69-android16-6-abA075FXXS8DZL1-4k", "2026-11-05",
               "ko-syms-6.12.69-android16-6-abA075FXXS8DZL1-4k.txt",
               "c2ea374da7456e9b5a413edd4c1b773ccb62ee5939d2887ff467359576337533",
               "CVE-2026-98260", "CVE-2026-99491", "/dev/uhid",
               "NOT be readonly", "panic/reboot", "0x1f556c", "0xdca90"]:
    check("GateLogic contains: " + needle[:48], needle in logic)
activity = read("app/src/main/java/com/ahmad/dzl1gate/MainActivity.java")
for needle in ["getPackageInfo", "Os.uname", "setEnabled(false)"]:
    check("MainActivity contains: " + needle, needle in activity)
forbidden = ["ProcessBuilder(", ".exec(", "loadLibrary", "System.load(",
             '"/system/bin/su"', '"/system/xbin/su"', "chmod", "insmod",
             "setEnabled(true)"]
both = logic + "\n" + activity
# Strip explanatory prose lines before scanning for dangerous tokens.
code_lines = [ln for ln in both.splitlines()
              if not ln.strip().startswith(("*", "//"))]
code = "\n".join(code_lines)
for tok in forbidden:
    check("no forbidden token: " + tok, tok not in code)
assets = list((root / "app/src/main/assets").glob("*"))
check("no bundled .ko/profile/ko-syms assets shipped", len(assets) == 0)
print("RESULT fails=%d" % len(fails))
sys.exit(1 if fails else 0)

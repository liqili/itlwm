#!/usr/bin/env python3
"""Each Xcode target compiles the same translation units as tools/build.py does for that macOS.

The Xcode project is what CI and most contributors build; tools/build.py is what works with only the Command Line
Tools and is what the AirDrop port was tested with. A source file added to one and not the other builds in one place
and leaves undefined symbols (a kext that won't load) in the other.
"""
from pathlib import Path
import importlib.util
import re

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("build", root / "tools/build.py")
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)
project = (root / "itlwm.xcodeproj/project.pbxproj").read_text()

paths = {}
for ref, body in re.findall(r"\t\t(\w{24}) /\* [^*]+? \*/ = \{(isa = PBXFileReference;[^}]*)\}", project):
    paths[ref] = re.search(r"path = \"?([^;\"]+)\"?;", body).group(1)
build_files = dict(re.findall(r"(\w{24}) /\* [^*]+? \*/ = \{isa = PBXBuildFile; fileRef = (\w{24})", project))


def xcode_sources(target):
    body = re.search(r"\w{24} /\* %s \*/ = \{\s*isa = PBXNativeTarget;(.*?)\n\t\t\};" % re.escape(target),
                     project, re.S).group(1)
    phase = re.search(r"(\w{24}) /\* Sources \*/", body).group(1)
    files = re.search(phase + r" /\* Sources \*/ = \{.*?files = \((.*?)\);", project, re.S).group(1)
    # Group-relative paths: compare by file name, which is unique among the kext's sources. An entry without a file
    # ("(null) in Sources", in upstream's Monterey target) compiles nothing.
    return sorted(paths[build_files[f]].split("/")[-1] for f in re.findall(r"(\w{24}) /\*", files) if f in build_files)


def script_sources(name):
    target = build.TARGETS[name]
    files = build.sources(target.get("v1", False), target.get("kind") == "itlwm")
    return sorted(f.name for f in files if target.get("wcl", True) or f.parent.name != "WCL")


pairs = {"itlwm": "itlwm", "AirportItlwm-High Sierra": "highsierra", "AirportItlwm-Mojave": "mojave",
         "AirportItlwm-Catalina": "catalina", "AirportItlwm-Big Sur": "bigsur", "AirportItlwm-Monterey": "monterey",
         "AirportItlwm-Ventura": "ventura", "AirportItlwm-Sonoma14.0": "sonoma14.0", "AirportItlwm-Sonoma14.4": "sonoma"}
failed = False
for xcode, script in pairs.items():
    a, b = xcode_sources(xcode), script_sources(script)
    if a != b:
        failed = True
        print("%s vs build.py %s: only in Xcode %s, only in build.py %s" % (
            xcode, script, sorted(set(a) - set(b)), sorted(set(b) - set(a))))
    else:
        print("%-26s = build.py %-10s (%d sources)" % (xcode, script, len(a)))
assert not failed

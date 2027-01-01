"""Offline RC6 diagnostic. Never export paths, infer rendering or change admission."""
import json
import re
import sys
from pathlib import Path

names = {
    "gameoverlayrenderer.dll": "steam",
    "gameoverlayrenderer64.dll": "steam",
    "discordhook.dll": "discord",
    "discordhook64.dll": "discord",
    "rtsshooks.dll": "rtss",
    "rtsshooks64.dll": "rtss",
    "graphics-hook32.dll": "capture",
    "graphics-hook64.dll": "capture",
    "nvspcap.dll": "nvidia",
    "nvspcap64.dll": "nvidia",
}

def classify(audit, delta):
    base, added, removed = set(), set(), set()
    count = 0
    gap = False
    complete = None
    for lines, initial in [(audit, True), (delta, False)]:
        for line in lines:
            if line.startswith("#"):
                if initial and (match:=re.match(r"# SAMPLE_COMPLETE 1 modules=(\d+)\b",line)):
                    complete=int(match[1])
                if not initial:
                    gap |= line.startswith(("# SAMPLE_UNAVAILABLE", "# OBSERVATION RESUMED"))
                continue
            if initial and line.startswith("sample\timage_size\tobserved_path\t"):
                continue
            fields = line.rstrip("\r\n").split("\t")
            op = fields[0]
            if initial and (op,len(fields)) in (("INTEGRITY_FILE",7),("INTEGRITY_SUMMARY_V1",9)):
                continue
            if initial and op == "1" and len(fields) == 12:
                count += 1
                pool = base
            elif not initial and op in ("ADDED","REMOVED","BASE_CHANGED","SIZE_CHANGED") and len(fields)==3:
                pool = removed if op=="REMOVED" else added
            else:
                gap = True
                continue
            component = names.get(re.split(r"[\\/]",fields[2])[-1].lower())
            if component:
                pool.add(component)
    return dict(rows=count, initial=sorted(base), later=sorted(added),
                removed=sorted(removed), gap=gap or not count or count!=complete, rendering="UNOBSERVED")

def inspect(a,b):
    ma=re.fullmatch(r"module-audit-(\d+-\d+)-\d+\.tsv",a.name)
    mb=re.fullmatch(r"module-delta-(\d+-\d+)-\d+\.tsv",b.name)
    if not ma or not mb or ma[1]!=mb[1] or a.parent!=b.parent:
        raise ValueError("expected paired Worker reports")
    if any(p.is_symlink() or not p.is_file() or p.stat().st_size>8388608 for p in (a,b)):
        raise ValueError("unsupported report")
    with a.open(encoding="utf8") as f,b.open(encoding="utf8") as g:
        return classify(f,g)

if __name__=="__main__":
    if sys.argv[1:]==["test"]:
        row="1\t10\tC:\\Game\\GameOverlayRenderer.DLL"+"\t-"*9
        r=classify(["INTEGRITY_FILE"+"\t-"*6,row,row+".old","# SAMPLE_COMPLETE 1 modules=2"],["ADDED\t22\tX/DiscordHook.dll","REMOVED\t1\tX/DiscordHook.dll"])
        assert r["initial"]==["steam"] and r["later"]==r["removed"]==["discord"] and not r["gap"]
        assert not classify([row.replace("DLL","dll.extra")],[])["initial"]
        assert classify([],[])["gap"] and classify([row,"# SAMPLE_COMPLETE 1 modules=1"],["# SAMPLE_UNAVAILABLE"])["gap"]
        assert classify(["bad"],[])["gap"] and "Game" not in json.dumps(r)
        print("D35 overlay tests OK")
    else:
        print(json.dumps(inspect(*map(Path,sys.argv[1:]))))

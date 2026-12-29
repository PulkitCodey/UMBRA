import csv, json, os
import ledger

FILES = {"services": "services.csv", "tasks": "tasks.csv", "startup": "startup.csv", "files": "files.csv", "software": "software.csv", "policy": "policy.csv"}

def load(path):
    if not path.exists(): return None
    with open(path, encoding="utf-8-sig", newline="") as f:
        return {r["Key"]: r for r in csv.DictReader(f)}

def diff(old_dir, new_dir):
    out = []
    for area, name in FILES.items():
        a, b = load(old_dir / name), load(new_dir / name)
        if a is None or b is None: continue
        for k in sorted(a.keys() | b.keys()):
            x, y = a.get(k), b.get(k)
            if x != y:
                change = "added" if x is None else "removed" if y is None else "changed"
                fields = [f for f in (x or y) if f != "Key" and (x or {}).get(f) != (y or {}).get(f)]
                out.append({"area": area, "item": k, "change": change,
                            "before": {f: x.get(f) for f in fields} if x else None,
                            "after": {f: y.get(f) for f in fields} if y else None})
    return out

def run(db=None):
    R = ledger.ROOT
    result = {"taken": ledger.now(), "baseline": diff(R/"baseline", R/"current"), "boot": diff(R/"boot", R/"current")}
    path = R / "diff.json"
    try: old = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError): old = {}
    if db:
        key = lambda d: json.dumps(d, sort_keys=True)
        seen = {key(d) for scope in ("baseline", "boot") for d in old.get(scope, [])}
        for scope in ("baseline", "boot"):
            for d in result[scope]:
                if key(d) in seen: continue
                seen.add(key(d))                # one alert, even if both scopes report it
                summary = f"{d['change']} {d['area']}: {d['item']} | before={d['before']} after={d['after']}"
                sev = 2 if d["change"] == "removed" else 3
                if ledger.add(db, result["taken"], "drift", 0, sev, summary, "diff.json", result["taken"] + summary):
                    ledger.notify(db, "drift", 0, sev, summary)
        db.commit()                      # alerts are stored before the change counts as seen
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(result), "utf-8")
        os.replace(tmp, path)
    return result

if __name__ == "__main__":
    r = run()
    for label, key in (("New since baseline", "baseline"), ("Changed since boot snapshot", "boot")):
        print(f"\n{label}: {len(r[key])}")
        for d in r[key]: print(f"  {d['change']:8}{d['area']:9}{d['item']}\n      before: {d['before']}\n      after:  {d['after']}")

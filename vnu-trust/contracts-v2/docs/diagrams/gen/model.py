"""Kieu du lieu cho inventory: mot ham, mot struct, mot module."""

def F(name, kind, params="", ret="", acq="", errors=(), events=(),
      reads=(), writes=(), creates=(), deletes=(), calls=(), flow=(), note=""):
    """kind: entry | friend | view | public | private"""
    def parse(sig):
        sig = sig.strip()
        if not sig:
            return []
        out, depth, cur = [], 0, ""
        for ch in sig:
            if ch in "<(":
                depth += 1
            elif ch in ">)":
                depth -= 1
            if ch == "," and depth == 0:
                out.append(cur.strip()); cur = ""
            else:
                cur += ch
        if cur.strip():
            out.append(cur.strip())
        res = []
        for p in out:
            n, _, t = p.partition(":")
            res.append({"name": n.strip(), "type": t.strip()})
        return res

    vis = {
        "entry":   "public entry",
        "friend":  "public(friend)",
        "view":    "public (#[view])",
        "public":  "public",
        "private": "private",
    }[kind]
    return {
        "name": name, "kind": kind, "visibility": vis,
        "params": parse(params),
        "returns": [r.strip() for r in ret.split(",") if r.strip()],
        "acquires": [a.strip() for a in acq.split(",") if a.strip()],
        "errors": [{"const": c, "code": n, "when": w} for (c, n, w) in errors],
        "events": list(events),
        "state": {"reads": list(reads), "writes": list(writes),
                  "creates": list(creates), "deletes": list(deletes)},
        "calls": list(calls),
        "called_by": [],          # dien tu dong trong build.py
        "flow": [list(s) for s in flow],
        "note": note,
    }


def S(name, abilities, fields, note=""):
    return {
        "name": name,
        "abilities": [a.strip() for a in abilities.split(",") if a.strip()],
        "fields": [{"name": n, "type": t, "note": c} for (n, t, c) in fields],
        "note": note,
    }


def M(name, file, uses, friends, structs, events, constants, functions, note=""):
    return {
        "address": "vnu", "name": name, "file": file,
        "uses": uses, "friends": friends,
        "structs": structs, "events": events,
        "constants": constants, "functions": functions, "note": note,
    }

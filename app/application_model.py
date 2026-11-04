"""BugHunt v6.2: offline, evidence-grounded application policy modeling.

No HTTP client, credential handling, active request replay, or automated disclosure.
Only abstract observations and reviewed policy labels are accepted.
"""
from __future__ import annotations
import hashlib
import json
import re
import sqlite3
from datetime import datetime, timezone

TAG = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
HASH = re.compile(r"^[0-9a-f]{64}$")
VERIFIED = {"verified_fixture", "documented_policy", "human_verified"}
SOURCES = VERIFIED | {"hypothesis", "unknown"}
POLICIES = {"owner_or_roles", "owner_or_shared_or_roles", "roles_only", "public", "unknown"}

class ModelError(ValueError):
    pass

def _fields(obj, required, optional=()):
    if not isinstance(obj, dict) or not set(required).issubset(obj) or set(obj) - (set(required) | set(optional)):
        raise ModelError("Invalid or unsupported structured fields")

def _tag(value):
    if not isinstance(value, str) or TAG.fullmatch(value) is None:
        raise ModelError("A short abstract tag is required")
    return value

def _references(values, allowed):
    if not isinstance(values, list) or len(values) > 40 or len(values) != len(set(map(str, values))):
        raise ModelError("Invalid or duplicate policy references")
    if not all(isinstance(value, str) and value in allowed for value in values):
        raise ModelError("Unknown policy reference")

def validate_model(model):
    try:
        encoded = json.dumps(model, ensure_ascii=False)
    except (ValueError, TypeError) as exc:
        raise ModelError("Application model must be JSON") from exc
    if len(encoded.encode()) > 60000:
        raise ModelError("Application model too large")
    _fields(model, {"name","actors","resources","workflows"})
    if not isinstance(model["name"], str) or not 1 <= len(model["name"]) <= 80 or re.search(r"[<>\r\n]",model["name"]):
        raise ModelError("Invalid model name")
    actors, resources, workflows = model["actors"], model["resources"], model["workflows"]
    if not (isinstance(actors,list) and isinstance(resources,list) and isinstance(workflows,list)):
        raise ModelError("Model collections must be arrays")
    if not (1 <= len(actors) <= 25 and 1 <= len(resources) <= 100 and len(workflows) <= 30):
        raise ModelError("Invalid collection sizes")
    for a in actors:
        _fields(a, {"tag","role"})
        _tag(a["tag"]); _tag(a["role"])
    names={a["tag"] for a in actors}
    roles={a["role"] for a in actors}
    if len(names)!=len(actors):
        raise ModelError("Duplicate actors")
    for r in resources:
        _fields(r, {"tag","owner","policy","allowed_roles","shared_with","policy_source"})
        _tag(r["tag"])
        if r["owner"] not in names or r["policy"] not in POLICIES or r["policy_source"] not in SOURCES:
            raise ModelError("Invalid owner, policy or policy provenance")
        _references(r["allowed_roles"],roles)
        _references(r["shared_with"],names)
    if len({r["tag"] for r in resources})!=len(resources):
        raise ModelError("Duplicate resources")
    for w in workflows:
        _fields(w, {"tag","states","rules"})
        _tag(w["tag"])
        states=w["states"]
        if not isinstance(states,list) or not 2 <= len(states) <= 30 or not isinstance(w["rules"],list) or len(w["rules"])>200:
            raise ModelError("Invalid workflow shape")
        for state in states: _tag(state)
        if len(set(states))!=len(states): raise ModelError("Duplicate workflow states")
        rules=set()
        for rule in w["rules"]:
            _fields(rule, {"from","to","action","role","decision","policy_source"})
            _tag(rule["action"])
            if (rule["from"] not in states or rule["to"] not in states
                or rule["role"] not in roles or rule["decision"] not in {"allow","deny"}
                or rule["policy_source"] not in SOURCES):
                raise ModelError("Invalid workflow rule")
            key=(rule["from"],rule["to"],rule["action"],rule["role"])
            if key in rules: raise ModelError("Duplicate or conflicting workflow rule")
            rules.add(key)
    if len({w["tag"] for w in workflows})!=len(workflows):
        raise ModelError("Duplicate workflows")
    return json.loads(encoded)

def _resource_rule(actor, resource):
    if resource["policy_source"] not in VERIFIED or resource["policy"]=="unknown":
        return None
    policy=resource["policy"]
    if policy=="public": return True
    if actor["role"] in resource["allowed_roles"]: return True
    if policy in ("owner_or_roles","owner_or_shared_or_roles") and actor["tag"]==resource["owner"]: return True
    if policy=="owner_or_shared_or_roles" and actor["tag"] in resource["shared_with"]: return True
    return False

def _workflow_rule(actor, workflow, event):
    matches=[r for r in workflow["rules"] if
             (r["from"],r["to"],r["action"],r["role"])==
             (event["from"],event["to"],event["action"],actor["role"])]
    return ((matches[0]["decision"]=="allow") if len(matches)==1 and matches[0]["policy_source"] in VERIFIED else None)

def _validate_event(event, actors, resources, workflows):
    if not isinstance(event,dict) or event.get("type") not in {"resource","workflow"}:
        raise ModelError("Invalid observation")
    required={"id","actor","type","server_verified","status"}
    if event["type"]=="resource":
        fields=required|{"resource","kind"}
        optional={"record_fingerprint","reference_fingerprint"}
    else:
        fields=required|{"workflow","from","to","action","effect","trace","step"}
        optional=set()
    _fields(event,fields,optional)
    _tag(event["id"])
    if event["actor"] not in actors or type(event["server_verified"]) is not bool or type(event["status"]) is not int or not 100<=event["status"]<=599:
        raise ModelError("Invalid observed actor, status or proof flag")
    if event["type"]=="resource":
        if event["resource"] not in resources or event["kind"] not in {"record","generic","denial","empty"}:
            raise ModelError("Invalid abstract resource observation")
        for key in optional:
            if key in event and (not isinstance(event[key],str) or not HASH.fullmatch(event[key])):
                raise ModelError("Only SHA-256 fingerprints are accepted")
    else:
        w=workflows.get(event["workflow"])
        if not w or event["from"] not in w["states"] or event["to"] not in w["states"]:
            raise ModelError("Unknown workflow state")
        _tag(event["trace"]);_tag(event["action"])
        if type(event["step"]) is not int or not 0<=event["step"]<=10000 or event["effect"] not in {"changed","none","unknown"}:
            raise ModelError("Invalid workflow observation")

def evaluate(model, observations):
    model=validate_model(model)
    if not isinstance(observations,list) or len(observations)>250:
        raise ModelError("Too many observations")
    actors={a["tag"]:a for a in model["actors"]}
    resources={r["tag"]:r for r in model["resources"]}
    workflows={w["tag"]:w for w in model["workflows"]}
    for event in observations:_validate_event(event,actors,resources,workflows)
    if len({e["id"] for e in observations})!=len(observations):
        raise ModelError("Duplicate observation ID")
    traces={}
    for e in observations:
        if e["type"]=="workflow":
            traces.setdefault((e["workflow"],e["trace"]),[]).append(e)
    inconsistent=set()
    for seq in traces.values():
        seq.sort(key=lambda e:e["step"])
        if len({e["step"] for e in seq})!=len(seq): raise ModelError("Duplicate workflow trace step")
        for last,current in zip(seq,seq[1:]):
            if last["actor"]!=current["actor"] or (last["effect"]=="changed" and last["to"]!=current["from"]):
                inconsistent.add(current["id"])
    results=[]
    for e in observations:
        if e["type"]=="resource":
            expected=_resource_rule(actors[e["actor"]],resources[e["resource"]])
            if expected is None:
                outcome,reason="inconclusive","No verified access policy"
            elif e["status"] in (401,403,404) and e["kind"]=="denial":
                outcome,reason="denied","Server denial observed"
            elif (expected is False and e["server_verified"] and e["status"]==200 and e["kind"]=="record"
                  and e.get("record_fingerprint") and e["record_fingerprint"]==e.get("reference_fingerprint")):
                outcome,reason="candidate","Verified deny rule contradicts matching protected-record evidence"
            elif expected is True and e["server_verified"] and e["status"]==200 and e["kind"]=="record":
                outcome,reason="allowed","Expected access observed"
            else:
                outcome,reason="inconclusive","HTTP status or metadata is not sufficient evidence"
        else:
            expected=_workflow_rule(actors[e["actor"]],workflows[e["workflow"]],e)
            if e["id"] in inconsistent:
                outcome,reason="inconclusive","Observed workflow trace is inconsistent"
            elif expected is None:
                outcome,reason="inconclusive","No verified role/state transition rule"
            elif e["status"] in (401,403,404) and e["effect"]=="none":
                outcome,reason="denied","Expected workflow denial observed"
            elif expected is False and e["server_verified"] and e["effect"]=="changed" and e["status"] in (200,201,202):
                outcome,reason="candidate","Verified deny rule contradicts attested server state change"
            elif expected is True and e["server_verified"] and e["effect"]=="changed":
                outcome,reason="allowed","Expected workflow change observed"
            else:
                outcome,reason="inconclusive","Server-side effect is not established"
        results.append({"id":e["id"],"type":e["type"],"outcome":outcome,"reason":reason,
                        "expected_access":expected,"confirmed":False})
    return {"model":model["name"],"total":len(results),"results":results,
            "counts":{kind:sum(r["outcome"]==kind for r in results)
                      for kind in ("candidate","allowed","denied","inconclusive")},
            "disclaimer":"These are unverified research leads. Independently validate before disclosure."}

def migrate(conn):
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS application_models (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      model_json TEXT NOT NULL,
      policy_digest TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_appmodels_program ON application_models(program_id);
    """)
    cols={row[1] for row in conn.execute("PRAGMA table_info(application_models)")}
    if "policy_digest" not in cols:
        conn.execute("ALTER TABLE application_models ADD COLUMN policy_digest TEXT NOT NULL DEFAULT ''")

def _scope_digest(row):
    fields={key:row[key] if key in row.keys() else "" for key in
            ("allowed_hosts","excluded_hosts","policy_url","policy_notes","policy_checked_at")}
    return hashlib.sha256(json.dumps(fields,sort_keys=True).encode()).hexdigest()

def save_model(conn,program_id,model):
    model=validate_model(model)
    p=conn.execute("SELECT * FROM programs WHERE id=?",(program_id,)).fetchone()
    if p is None:raise LookupError("Program not found")
    if not p["authorized"]:raise ModelError("Program authorization required")
    stamp=datetime.now(timezone.utc).isoformat(timespec="seconds")
    cur=conn.execute("INSERT INTO application_models(program_id,name,model_json,policy_digest,created_at) VALUES(?,?,?,?,?)",
                     (program_id,model["name"],json.dumps(model,separators=(",",":")),_scope_digest(p),stamp))
    return {"id":cur.lastrowid,"program_id":program_id,"name":model["name"],"created_at":stamp}

def list_models(conn,program_id):
    return [dict(row) for row in conn.execute(
        "SELECT id,program_id,name,created_at FROM application_models WHERE program_id=? ORDER BY id DESC LIMIT 100",(program_id,))]

def get_model(conn,program_id,model_id):
    row=conn.execute("SELECT model_json,policy_digest FROM application_models WHERE id=? AND program_id=?",(model_id,program_id)).fetchone()
    if row is None:raise LookupError("Application model not found in this program")
    program=conn.execute("SELECT * FROM programs WHERE id=?",(program_id,)).fetchone()
    if program is None or not program["authorized"]:raise LookupError("Program authorization required")
    if row["policy_digest"]!=_scope_digest(program):
        raise ModelError("Policy scope changed: review and recreate this model")
    return json.loads(row["model_json"])

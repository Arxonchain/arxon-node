"""Arxon testnet. Single local RPC reader. Only public EVM summaries leave SQLite."""
import json, os, re, sqlite3, time, http.client, logging
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

STATE = Path(os.getenv("ARXON_STATE", "/var/lib/arxonhistory"))
PUBLIC = STATE / "feed"
pool = ThreadPoolExecutor(2)
def rpc(method, *params):
    conn = http.client.HTTPConnection("127.0.0.1", 9944, timeout=5)
    try:
        data = json.dumps(dict(jsonrpc="2.0", id=1, method="eth_"+method, params=params))
        conn.request("POST", "/", data, {"Content-Type":"application/json","Host":"127.0.0.1"})
        result = json.load(conn.getresponse()).get("result")
        if result is None:
            raise ValueError("Unavailable RPC method or data: "+method)
        return result
    finally:
        conn.close()

def block(n):
    b = rpc("getBlockByNumber", hex(n), True)
    if int(b["number"],16)!=n or not isinstance(b["transactions"],list):
        raise ValueError("Wrong block")
    return b

def write(name, data):
    target = PUBLIC / (name+".json")
    tmp = target.with_suffix(".tmp")
    tmp.write_text(json.dumps(data,separators=(',',':')))
    tmp.replace(target)

def setup():
    PUBLIC.mkdir(parents=True,exist_ok=True)
    db=sqlite3.connect(STATE/"history.sqlite")
    db.executescript("""
    PRAGMA journal_mode=WAL;
    CREATE TABLE IF NOT EXISTS blocks(n INTEGER PRIMARY KEY,h TEXT,parent TEXT,stamp TEXT,gas TEXT,c INTEGER);
    CREATE TABLE IF NOT EXISTS activity(owner TEXT,n INTEGER,pos INTEGER,body TEXT,PRIMARY KEY(owner,n,pos)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS dirty(owner TEXT,bucket INTEGER,PRIMARY KEY(owner,bucket));
    CREATE TABLE IF NOT EXISTS groupsizes(owner TEXT,bucket INTEGER,c INTEGER,PRIMARY KEY(owner,bucket));
    """)
    return db

def store(db,b):
    n=int(b["number"],16)
    db.execute("INSERT INTO blocks VALUES(?,?,?,?,?,?)",(n,b["hash"],b["parentHash"],b["timestamp"],b["gasUsed"],len(b["transactions"])))
    for pos,t in enumerate(b["transactions"]):
        if not isinstance(t,dict) or not re.fullmatch(r'0x[0-9a-fA-F]{64}',t["hash"]):
            raise ValueError("Incomplete transaction")
        brief=dict(hash=t["hash"],blockNumber=hex(n),to=t.get("to"),input=t["input"][:10],value=t["value"])
        for owner in {"all",t["from"].lower(),(t.get("to") or "").lower()}-{""}:
            if owner!="all" and not re.fullmatch("0x[0-9a-f]{40}",owner):
                raise ValueError("Invalid public address")
            db.execute("INSERT INTO activity VALUES(?,?,?,?)",(owner,n,pos,json.dumps(brief)))
            db.execute("INSERT OR IGNORE INTO dirty VALUES(?,?)",(owner,n//1024))

def publish(db,gas):
    # Rebuild only buckets containing new or reorganized transactions.
    with db:
        owners=set()
        for owner,g in db.execute("SELECT owner,bucket FROM dirty").fetchall():
            owners.add(owner)
            rows=db.execute("SELECT body FROM activity WHERE owner=? AND n BETWEEN ? AND ? ORDER BY n DESC,pos DESC",(owner,g*1024,g*1024+1023))
            count=0
            while True:
                page=rows.fetchmany(40)
                if not page:break
                write(f"{owner}.{g}.{count//40}",[json.loads(x[0]) for x in page])
                count+=len(page)
            db.execute("INSERT OR REPLACE INTO groupsizes VALUES(?,?,?)",(owner,g,count))
        for owner in owners|{"all"}:
            groups=db.execute("SELECT bucket,c FROM groupsizes WHERE owner=? AND c>0 ORDER BY bucket DESC",(owner,)).fetchall()
            if owner=="all":total=sum(c for _,c in groups)
            if owner in owners or not (PUBLIC/(owner+".json")).exists():
                write(owner,groups)
        db.execute("DELETE FROM dirty")
    rows=db.execute("SELECT n,h,stamp,gas,c FROM blocks ORDER BY n DESC LIMIT 12")
    blocks=[dict(number=hex(n),hash=h,timestamp=s,gasUsed=g,count=c) for n,h,s,g,c in rows]
    recent=[json.loads(r[0]) for r in db.execute("SELECT body FROM activity WHERE owner='all' ORDER BY n DESC,pos DESC LIMIT 6")]
    complete=db.execute("SELECT min(n) FROM blocks").fetchone()[0]==0
    write("live",dict(chain=7171,updated=int(time.time()),blocks=blocks,gas=gas,recent=recent,total=total if complete else None))

def sync(db):
    if int(rpc("chainId"),16)!=7171:raise ValueError("Wrong network")
    head=int(rpc("blockNumber"),16)
    top=db.execute("SELECT max(n) FROM blocks").fetchone()[0]
    if top is not None and head<top:raise ValueError("Waiting for node to catch up")
    with db:
        if top is None:
            store(db,block(head))
            top=head
        else:
            # Find common ancestor on reorg, never publish a mixed fork.
            probe=top
            while probe>=0:
                saved=db.execute("SELECT h FROM blocks WHERE n=?",(probe,)).fetchone()
                if not saved or saved[0]==block(probe)["hash"]: break
                probe-=1
            if probe!=top:
                db.execute("INSERT OR IGNORE INTO dirty SELECT owner,n/1024 FROM activity WHERE n>?",(probe,))
                db.execute("DELETE FROM activity WHERE n>?",(probe,))
                db.execute("DELETE FROM blocks WHERE n>?",(probe,))
                top=probe
            for n in range(top+1,min(head,top+64)+1):
                b=block(n)
                previous=db.execute("SELECT h FROM blocks WHERE n=?",(n-1,)).fetchone()
                if previous and previous[0]!=b["parentHash"]:raise ValueError("Chain changed")
                store(db,b)
    return head==db.execute("SELECT max(n) FROM blocks").fetchone()[0]

def backfill(db):
    n,parent=db.execute("SELECT n,parent FROM blocks ORDER BY n LIMIT 1").fetchone()
    if not n:return False
    with db:
        for b in pool.map(block,range(n-1,max(-1,n-17),-1)):
            if b["hash"]!=parent:raise ValueError("Archive discontinuity")
            store(db,b)
            parent=b["parentHash"]
    return True

def run():
    db=setup()
    gas=None
    deadline=0
    while True:
        try:
            ready=sync(db)
            if not ready:time.sleep(.25);continue
            if time.monotonic()>deadline:
                try:gas=rpc("gasPrice")
                except Exception:gas=None
                deadline=time.monotonic()+30
            publish(db,gas)
        except Exception:
            logging.exception("Live update failed")
            time.sleep(4)
            continue
        until=time.monotonic()+1.5
        while time.monotonic()<until:
            try:
                if not backfill(db):break
            except Exception:
                logging.exception("History paused. Retrying without skipping blocks")
                time.sleep(1)
                break
            time.sleep(.25)
        time.sleep(max(0,until-time.monotonic()))
if __name__=="__main__":run()

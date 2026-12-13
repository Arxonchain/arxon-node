"""Read one snapshot without holding a write lock or disclosing addresses."""
import sqlite3

db=sqlite3.connect('file:/var/lib/arxonhistory/history.sqlite?mode=ro',uri=True,timeout=10)
db.execute('PRAGMA query_only=ON')
db.execute('BEGIN')
lo,hi,n,total=db.execute('SELECT min(n),max(n),count(*),sum(c) FROM blocks').fetchone()
if not n:raise SystemExit('Database is empty')
rows=db.execute("SELECT count(*) FROM activity WHERE owner='all'").fetchone()[0]
buckets=db.execute("SELECT coalesce(sum(c),0) FROM groupsizes WHERE owner='all'").fetchone()[0]
dirty=db.execute("SELECT count(*) FROM dirty").fetchone()[0]
gap=db.execute("SELECT 1 FROM blocks b JOIN blocks p ON p.n=b.n-1 WHERE p.h!=b.parent LIMIT 1").fetchone()
db.close()
print('Earliest block',lo,'Latest block',hi)
if n!=hi-lo+1 or gap or total!=rows:raise SystemExit('History mismatch. Check indexer logs.')
if dirty:print('Feed publication pending')
elif rows!=buckets:raise SystemExit('Published group totals disagree')
print('History still filling' if lo else 'Complete EVM history through this snapshot')
if not lo:print('EVM transactions',total)

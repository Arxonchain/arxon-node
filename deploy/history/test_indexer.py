import indexer as x
import tempfile, json
from pathlib import Path
from unittest.mock import patch

def ident(n): return '0x'+format(n,'064x')
addr='0x'+'1'*40
head=2200
fork=False
def mock(method,*params):
    if method=='chainId':return hex(7171)
    if method=='blockNumber':return hex(head)
    n=int(params[0],16)
    txs=[]
    if n in (0,2,1101,2200,2201) and not (fork and n==2201):
        for i in range(46 if n==2 else 1):
            txs.append(dict(hash=ident(100000+n*50+i),to=addr,input='0x',value='0x1',**{'from':addr}))
    return dict(hash=ident(n+5000 if fork and n==2201 else n),number=hex(n),parentHash=ident(max(0,n-1)),transactions=txs,timestamp=hex(n*6),gasUsed='0x0')

def read(k):return json.loads((x.PUBLIC/(k+'.json')).read_text())
with tempfile.TemporaryDirectory() as td,patch.object(x,'rpc',mock):
    x.STATE=Path(td)
    x.PUBLIC=x.STATE/'feed'
    db=x.setup()
    x.sync(db)
    x.publish(db,None)
    assert read('live')['total'] is None
    x.backfill(db)
    db.close()
    db=x.setup()
    while x.backfill(db):pass
    x.publish(db,None)
    assert read('live')['total']==49
    assert read('all')==read(addr)==[[2,1],[1,1],[0,47]]
    assert len(read('all.0.1'))==7
    head+=1
    for _ in range(2):
        x.sync(db)
        x.publish(db,None)
        assert read('live')['total']==50
    fork=True
    x.sync(db)
    x.publish(db,None)
    assert read('live')['total']==49
    assert read('live')['blocks'][0]['count']==0
    print('History, restart, self transfers, page splits, genesis and reorg passed')

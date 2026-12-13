"""Add .org aliases to the known locally managed Arxon tunnel. Preserve existing rules."""
import re,sys
from pathlib import Path
def extend(original):
    if re.search(r'(?i)(?:scan|rpc-test|app|faucet)\.arxonchain\.org',original):
        raise ValueError("Existing .org rules detected. Review before changing them.")
    final=re.search(r'(?m)^([ ]*)- service: http_status:404[ ]*$',original)
    if not final or not all(h+'.arxonchain.xyz' in original for h in ['scan','app','rpc-test']):
        raise ValueError("Unexpected tunnel layout. No changes applied.")
    pad=final[1]
    rules=[]
    for host,port,path in [('faucet',8787,'^/faucet$'),('faucet',18782,None),('scan',8787,None),('rpc-test',8787,None),('app',8787,None)]:
        rules.append(pad+'- hostname: '+host+'.arxonchain.org')
        if path:rules.append(pad+'  path: '+path)
        rules.append(pad+'  service: http://127.0.0.1:'+str(port))
    return original[:final.start()]+'\n'.join(rules)+'\n'+original[final.start():]
if __name__=='__main__':
    Path(sys.argv[2]).write_text(extend(Path(sys.argv[1]).read_text()))

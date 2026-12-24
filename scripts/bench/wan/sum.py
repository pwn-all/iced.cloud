import json,sys,re,os
failed=False
for f in sys.argv[1:]:
    try: j=json.load(open(f))
    except Exception as e: print(f,'bad',e); failed=True; continue
    b=j.get('bytes') or 0; bulk=j.get('bulk'); fa=j.get('fromApproval')
    q=f[:-5]+'.q'; drops=''
    if os.path.exists(q):
        vals=[int(l.split()[1]) for l in open(q) if len(l.split())>=2 and l.split()[1].isdigit()]
        if vals: drops=str(vals[-1]-vals[0])
    ok=bool(j.get('ok') and j.get('verified')); failed|=not ok
    print(os.path.basename(f)[:-5], 'ok' if ok else 'FAIL',
      'bulkMbit=%.1f'%(b*8/(bulk*1000)) if bulk else 'bulk=?',
      'e2eMbit=%.1f'%(b*8/(fa*1000)) if fa else '', 'appr=%s first=%s bulk=%s tail=%s'%(fa,j.get('toFirst'),bulk,j.get('tail')),
      'dup=%s'%j.get('duplicateBytes'), 'wire=%s'%j.get('maxWire'), 'drops=%s'%drops, 'lanes=%s'%(j.get('arrivals',{}).get('laneStartsMs')))
sys.exit(failed)

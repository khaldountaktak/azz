"""Validate the inheritance delta against the visible management group topology."""
from .focused import MG,norm,within
from .inventory import prop


def validate_projection(a,topology,tenant=None):
    problems=[]; sub='/subscriptions/'+a['subscription']; parents={}
    for node in topology:
        key=norm(node.get('id')); parent=norm(node.get('parent')) if node.get('parent') else None
        if key in parents or key=='/': problems.append('Topology duplicate or invalid node: '+key)
        parents[key]=parent
    roots=[k for k,v in parents.items() if v is None]
    if len(roots)!=1 or not roots[0].startswith(MG.lower()): problems.append('Topology must have one accessible management group root')
    for key in parents:
        seen=set();cur=key
        while cur is not None:
            if cur in seen or cur not in parents: problems.append('Topology cycle or disconnected node: '+key);break
            seen.add(cur);cur=parents[cur]
    def chain(mg):
        cur=norm(MG+mg);seen=set()
        while cur in parents and cur not in seen:
            seen.add(cur);cur=parents[cur]
        return seen
    old=chain(a['source']);new=chain(a['target']);shared=old&new
    if not old or not new or not shared or parents.get(norm(sub))!=norm(MG+a['source']): problems.append('Topology does not establish a common accessible root and pilot membership')
    for kind,d in a['delta'].items():
        seen=set()
        for part in ('retained','lost','gained'):
            for r in d.get(part,[]):
                rid=norm(r.get('id'));scope=norm(prop(r,'scope')); known=scope in parents
                if rid in seen: problems.append('Duplicate assignment in '+kind+' projection: '+rid)
                seen.add(rid)
                if not prop(r,'scope') or not within(rid,scope): problems.append('Invalid observed assignment scope: '+rid);continue
                if within(scope,sub):
                    if part!='retained': problems.append('Pilot-local assignment unexpectedly '+part+': '+rid)
                    continue
                if scope=='/' or scope in shared:
                    if part!='retained': problems.append('Common ancestor assignment inconsistently '+part+': '+rid)
                elif known:
                    expected='lost' if scope in old else 'gained' if scope in new else None
                    if part!=expected: problems.append('Assignment outside expected '+part+' ancestry: '+rid)
                elif scope.startswith(MG.lower()):
                    # No direct root read needed. Unknown common inherited scopes are
                    # allowed when observed on both endpoints; a differential is unsafe.
                    if part!='retained' or (tenant and len(roots)==1 and roots[0]==norm(MG+tenant)): problems.append('Unverified ancestor assignment outside established ancestry: '+rid)
                else: problems.append('Assignment outside selected pilot and MG ancestry: '+rid)
    return list(dict.fromkeys(problems))

"""Small provider/strategy registry; compiler remains the trusted operation adapter."""
from ..providers.policy import PolicyProvider
from ..providers.rbac import RbacProvider
from ..focused import norm, MG
from ..inventory import prop

class StrategyRegistry:
    def __init__(self, providers=None):
        self.providers={p.kind:p for p in (providers if providers is not None else (PolicyProvider(),RbacProvider()))}
    def evaluate(self,kind,source,future,bundle,covers,exrefs=(),profile=None):
        candidates=self.providers[kind].candidates(source,future,bundle,covers,exrefs)
        profile=profile or {}
        if kind=='policies' and profile.get('recreate_lost_policy_assignments'):
            candidates=[]
        if kind=='policies' and not profile.get('allow_cross_id_policy_reuse',True):candidates=[x for x in candidates if x['relation']=='IDENTICAL_CONFIGURATION']
        if kind=='roles' and not profile.get('allow_equivalent_role_reuse',True):candidates=[x for x in candidates if x['relation']=='IDENTICAL_CONFIGURATION']
        # Keep equivalent grants at their existing ancestor rather than
        # favoring an already-local duplicate. Never move or edit an ancestor.
        lookup={norm(r['id']):r for r in future}
        parents={norm(n['id']):norm(n.get('parent')) for n in bundle.get('topology') or []}
        chain={};cursor=norm(MG+bundle['analysis']['target'])
        while cursor in parents and cursor not in chain:
            chain[cursor]=len(chain);cursor=parents[cursor]
        def rank(c):
            scope=norm(prop(lookup.get(norm(c['candidate']),{}),'scope'))
            depth=chain.get(scope, len(chain)+1 if scope.startswith(MG.lower()) or scope=='/' else -1)
            return (c['priority'],-depth,norm(c['candidate']))
        candidates.sort(key=rank)
        options=candidates+[{'strategy':'RECREATE','candidate':'','relation':'PRESERVE_SOURCE','priority':10}]
        # Feasibility of recreate is independently checked by compiler. No arbitrary
        # runtime callback or untrusted configuration is executed.
        return {'object':source['id'],'kind':kind,'selected':options[0],'candidates':options}

"""Generate a fictional Azure-JSON fixture. All IDs, rule bodies and resources are synthetic."""
import json
from pathlib import Path
import uuid

MG='/providers/Microsoft.Management/managementGroups/'
AUTH='/providers/Microsoft.Authorization/'
def uid(label):return str(uuid.uuid5(uuid.NAMESPACE_URL,'fictional-migration-demo-v45/'+label))
TENANT=uid('tenant');SID=uid('pilot');SUB='/subscriptions/'+SID
ALZ=MG+'example-alz';LZ=MG+'example-landing-zones';SRC=MG+'example-workload-source';DST=MG+'example-workload-target';ROOT=MG+TENANT
SIBS=['/subscriptions/'+uid('sibling'+str(i)) for i in (1,2)]
MI=uid('old-lock-identity');OWNER=uid('workload-owners')

def group(id,name,children):return {'id':id,'name':id.rsplit('/',1)[-1],'displayName':name,'type':'Microsoft.Management/managementGroups','tenantId':TENANT,'children':children}
def subscription(id,name):return {'id':id,'name':id.rsplit('/',1)[-1],'displayName':name,'type':'/subscriptions','children':None}

def fixture():
    tree=group(ALZ,'Example Azure Landing Zone',[
        group(LZ,'Landing Zones',[
            group(SRC,'Workload Source',[subscription(SIBS[0],'Sibling 1'),subscription(SIBS[1],'Sibling 2'),subscription(SUB,'Pilot 3')]),
            group(DST,'Workload Destination',[group(MG+'example-destination-emea','EMEA',[group(MG+'example-destination-lab','LAB',[subscription('/subscriptions/'+uid('target-existing'),'Existing destination workload')])])]),
            group(MG+'example-other-workloads','Other workloads',[])]),
        group(MG+'example-platform','Platform',[group(MG+'example-connectivity','Connectivity',[]),group(MG+'example-identity','Identity',[]),group(MG+'example-management','Management',[])]),
        group(MG+'example-sandbox','Sandbox',[])])
    definitions=[];roles=[];before=[];after=[];source_roles=[];target_roles=[]
    def definition(name,condition,effect='deny',scope='',parameters=None,details=None):
        did=scope+AUTH+'policyDefinitions/'+(name if scope else uid('policy-'+name));p={'displayName':name,'policyType':'Custom' if scope else 'BuiltIn','mode':'All','policyRule':{'if':condition,'then':{'effect':effect}}}
        if parameters:p['parameters']=parameters
        if details:p['policyRule']['then']['details']=details
        definitions.append({'id':did,'properties':p});return did
    def assignment(scope,name,did,**props):return {'id':scope+AUTH+'policyAssignments/'+name,'name':name,'displayName':name,'scope':scope,'policyDefinitionId':did,'enforcementMode':'Default',**props}
    audit=definition('fictional-common-audit',{'field':'tags[example]','exists':'false'},'audit')
    for scope,count,prefix in [(ROOT,2,'tenant-audit'),(ALZ,10,'alz-audit'),(LZ,7,'workloads-audit')]:
        for i in range(count):
            r=assignment(scope,prefix+'-'+str(i+1),audit);before.append(r);after.append(r)
    before.append(assignment(SUB,'local-audit',audit))
    excluded=[SUB+'/resourceGroups/'+n for n in ('example-network','example-security','example-networkwatcher')]
    all_excluded=excluded+[s+'/resourceGroups/example-excluded-'+str(j) for s,n in zip(SIBS,(3,4)) for j in range(n)]
    locations=definition('fictional-allowed-locations',{'field':'location','notIn':"[parameters('allowed')]"},parameters={'allowed':{'type':'Array','defaultValue':['francecentral']}})
    rtypes=['Microsoft.Compute/virtualMachines','Microsoft.KeyVault/vaults','Microsoft.ServiceBus/namespaces','Microsoft.Web/sites','Microsoft.Insights/components','Microsoft.OperationalInsights/workspaces']
    types=definition('fictional-allowed-types',{'field':'type','notIn':rtypes})
    def guarded(name,resource,field,value):return definition(name,{'allOf':[{'field':'type','equals':resource},{'field':field,'notEquals':value}]})
    kv=guarded('fictional-vault-rbac','Microsoft.KeyVault/vaults','Microsoft.KeyVault/vaults/enableRbacAuthorization',True)
    delete=guarded('fictional-vault-delete-protection','Microsoft.KeyVault/vaults','Microsoft.KeyVault/vaults/enablePurgeProtection',True)
    sb=guarded('fictional-servicebus-auth','Microsoft.ServiceBus/namespaces','Microsoft.ServiceBus/namespaces/disableLocalAuth',True)
    fn=guarded('fictional-function-network','Microsoft.Web/sites','Microsoft.Web/sites/virtualNetworkSubnetId','example-subnet')
    before.extend([assignment(SRC,'allowed-locations',locations,notScopes=all_excluded,parameters={'allowed':{'value':['francecentral']}}),assignment(SRC,'allowed-resource-types',types),assignment(SRC,'vault-rbac-only',kv),assignment(SRC,'vault-deletion-protection',delete),assignment(SRC,'servicebus-disable-local-auth',sb),assignment(SRC,'function-network',fn)])
    after.extend([assignment(DST,'destination-locations',locations,notScopes=excluded,parameters={'allowed':{'value':['francecentral']}}),assignment(DST,'destination-vault-rbac',kv),assignment(DST,'destination-vault-deletion-protection',delete),assignment(DST,'destination-extra-audit',audit)])
    def role(name,scope,permissions,custom=False):
        rid=scope+AUTH+'roleDefinitions/'+uid('role-'+name) if scope!='/' else AUTH+'roleDefinitions/'+uid('role-'+name)
        roles.append({'id':rid,'roleName':name,'roleType':'CustomRole' if custom else 'BuiltInRole','assignableScopes':[scope],'permissions':permissions});return rid
    broad=role('Example landing zone contributor',ALZ,[{'actions':['*'],'notActions':['Microsoft.Authorization/*/write','Microsoft.Authorization/*/delete','Microsoft.Authorization/elevateAccess/action'],'dataActions':[],'notDataActions':[]}],True)
    locks=role('Example locks contributor','/',[{'actions':['Microsoft.Authorization/locks/*'],'notActions':[]}])
    owner=role('Owner','/',[{'actions':['*'],'notActions':[]}]);reader=role('Example reader','/',[{'actions':['*/read'],'notActions':[]}])
    members=[]
    for name,rtype,declared in [('app-insights','Microsoft.Insights/components',locks),('function-app','Microsoft.Web/sites',locks),('log-analytics','Microsoft.OperationalInsights/workspaces',locks),('service-bus','Microsoft.ServiceBus/namespaces',owner)]:
        # Illustrative template only, not a reconstruction of any production rule.
        details={'type':'Microsoft.Authorization/locks','existenceCondition':{'field':'Microsoft.Authorization/locks/level','equals':'CanNotDelete'},'roleDefinitionIds':[declared], 'deployment':{'properties':{'mode':'incremental','template':{'$schema':'https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#','contentVersion':'1.0.0.0','resources':[]}}}}
        did=definition('example-lock-'+name,{'field':'type','equals':rtype},"[parameters('effect')]",SRC,{'effect':{'type':'String','defaultValue':'DeployIfNotExists','allowedValues':['DeployIfNotExists','Disabled']}},details)
        members.append({'policyDefinitionId':did,'policyDefinitionReferenceId':name,'parameters':{'effect':{'value':"[parameters('effect')]"}}})
    initiative=SRC+AUTH+'policySetDefinitions/example-resource-locks';definitions.append({'id':initiative,'properties':{'displayName':'Example resource locks','policyType':'Custom','parameters':{'effect':{'type':'String','defaultValue':'DeployIfNotExists'}},'policyDefinitions':members}})
    lock_assignment=assignment(SRC,'deploy-resource-locks',initiative,notScopes=all_excluded,parameters={'effect':{'value':'DeployIfNotExists'}},identity={'type':'SystemAssigned','principalId':MI,'tenantId':TENANT},location='francecentral');before.append(lock_assignment)
    def grant(scope,label,rid,principal,kind):return {'id':scope+AUTH+'roleAssignments/'+uid(label),'name':label,'scope':scope,'roleDefinitionId':rid,'principalId':principal,'principalType':kind}
    common=grant(ALZ,'common-read',reader,uid('common-readers'),'Group');source_roles.append(common);target_roles.append(common)
    source_roles.extend([grant(SRC,'old-locks',locks,MI,'ServicePrincipal'),grant(SRC,'old-contributor',broad,MI,'ServicePrincipal'),grant(SRC,'source-owner',owner,OWNER,'Group'),grant(SUB,'local-read',reader,uid('local-reader'),'Group')]);target_roles.append(grant(DST,'destination-owner',owner,OWNER,'Group'))
    resources=[{'id':SUB+'/resourceGroups/example-app/providers/'+t+'/example-'+str(i),'type':t,'location':'francecentral'} for i,t in enumerate(rtypes,1)]
    return {'fictional':True,'tenant':TENANT,'subscription':SID,'source':SRC.rsplit('/',1)[-1],'target':DST.rsplit('/',1)[-1],'topology_root':ALZ.rsplit('/',1)[-1],'hierarchy':tree,'source_policies':before,'target_policies':after,'definitions':definitions,'source_roles':source_roles,'target_roles':target_roles,'role_definitions':roles,'source_exemptions':[],'target_exemptions':[],'resources':resources,'compliance':{'results':{'nonCompliantResources':25,'nonCompliantPolicies':5}},'policy_states':[],'notes':['All resource IDs, names, principal IDs, rule bodies, destination assignments and resource inventory are invented. The historical assignment count pattern and lock/identity relationships inspired the shape.','Compliance summary is illustrative; detailed compliance states are intentionally not reconstructed.','The synthetic lock deployment template is a placeholder for testing reference wiring only; never deploy it.','Compatible scenario is deliberately unversioned. Versioned scenario adds a 1.*.* selector to reproduce the observed class of limitation.']}

if __name__=='__main__':
    path=Path(__file__).parent/'fixtures'/'example-landing-zone.json';path.write_text(json.dumps(fixture(),indent=2)+'\n');print(path)

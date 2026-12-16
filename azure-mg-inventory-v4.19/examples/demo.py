"""Synthetic offline migration demo; does not import AzureClient or call Azure."""
import argparse
import copy
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from src.compiler import write
from src.plan_report import plan_snapshot

TENANT='11111111-1111-1111-1111-111111111111'
SUBSCRIPTION='22222222-2222-2222-2222-222222222222'
PRINCIPAL='33333333-3333-3333-3333-333333333333'
MG='/providers/Microsoft.Management/managementGroups/'
AUTH='/providers/Microsoft.Authorization/'
ROOT=MG+'example-root';SOURCE=MG+'example-source';TARGET=MG+'example-target';SUB='/subscriptions/'+SUBSCRIPTION


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--scenario',choices=['clean','conflict','broad-grant'],default='conflict');args=p.parse_args()
    os.umask(0o077)
    now=datetime.now(timezone.utc);out=Path('snapshots')/('demo-'+args.scenario+'-'+now.strftime('%Y%m%d-%H%M%S-%f'));out.mkdir(parents=True,exist_ok=False)
    for folder in ('policies/custom','policies/builtin','iam/role-definitions','scope-data'):(out/folder).mkdir(parents=True,exist_ok=True)
    def definition(scope,name,regions):
        rid=scope+AUTH+'policyDefinitions/'+name
        return {'id':rid,'properties':{'displayName':name,'policyType':'Custom','mode':'All','policyRule':{'if':{'field':'location','notIn':regions},'then':{'effect':'deny'}}}}
    def policy(scope,name,did):return {'id':scope+AUTH+'policyAssignments/'+name,'scope':scope,'name':name,'displayName':name,'policyDefinitionId':did,'enforcementMode':'Default'}
    empty=dict(status='observed-projection',retained=[],lost=[],gained=[],before_count=0,projected_count=0)
    delta={k:copy.deepcopy(empty) for k in ('policies','roles','exemptions')}
    if args.scenario!='broad-grant':
        old=definition(SOURCE,'Example source location guard',['eastus']);write(out/'policies/custom/source.json',old)
        delta['policies']['lost']=[policy(SOURCE,'Source region restriction',old['id'])]
        if args.scenario=='conflict':
            new=definition(TARGET,'Example destination location guard',['westus']);write(out/'policies/custom/target.json',new)
            delta['policies']['gained']=[policy(TARGET,'Destination region restriction',new['id'])]
    else:
        roleid=AUTH+'roleDefinitions/44444444-4444-4444-4444-444444444444'
        role={'id':roleid,'roleName':'Example broad resource contributor','assignableScopes':['/'],'permissions':[{'actions':['*'],'notActions':['Microsoft.Authorization/*/write','Microsoft.Authorization/*/delete','Microsoft.Authorization/elevateAccess/action']}]}
        write(out/'iam/role-definitions/contributor.json',role)
        delta['roles']['lost']=[{'id':SOURCE+AUTH+'roleAssignments/55555555-5555-5555-5555-555555555555','scope':SOURCE,'roleDefinitionId':roleid,'principalId':PRINCIPAL,'principalType':'Group'}]
    for d in delta.values():d['before_count']=len(d['retained'])+len(d['lost']);d['projected_count']=len(d['retained'])+len(d['gained'])
    write(out/'metadata.json',{'tenant_id':TENANT,'timestamp':now.isoformat(),'detailed_states':True,'error_count':0,'synthetic_demo':True,'warnings':['Synthetic example. Never use as real migration evidence.']})
    write(out/'migration-impact.json',{'subscription':SUBSCRIPTION,'source':'example-source','target':'example-target','observed_only':False,'status':'projection-only','delta':delta,'findings':[]})
    write(out/'errors.json',[]);write(out/'iam/managed-identities.json',[]);write(out/'scope-data/compliance.json',{'synthetic_demo':True})
    write(out/'topology.json',[{'id':ROOT,'parent':None,'name':'Example landing zone','type':'management-group'},{'id':SOURCE,'parent':ROOT,'name':'Example source','type':'management-group'},{'id':TARGET,'parent':ROOT,'name':'Example destination','type':'management-group'},{'id':SUB,'parent':SOURCE,'name':'Example pilot','type':'subscription'}])
    result=plan_snapshot(out)
    print('Synthetic demo: NO AZURE CONNECTION OR WRITES')
    print('Snapshot:',out);print('Status:',result['status']);print('Report:',out/'reports/report.html')

if __name__=='__main__':main()

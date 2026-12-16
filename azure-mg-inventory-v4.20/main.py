import argparse
import sys
from src.comparator import compare
from src.diagnostics import diagnostic, emit
import os
import uuid
import re
from datetime import datetime, timezone
from pathlib import Path
from src.azure_client import AzureClient
from src.focused import FocusedInventory


def plan_exit(result):
    return 3 if result['status']=='DECISION_REQUIRED' else 2 if result['blockers'] else 0

def show_plan(snapshot,result,log_level="verbose"):
    from collections import Counter
    from src.guided_log import terminal_issues
    print('Plan status:',result['status'])
    print('Saved plan:',snapshot/'saved-plan.json')
    print('Operator runbook:',snapshot/'migration-runbook.md')
    print('Reusable request:',snapshot/'migration-request.json')
    print('Report:',snapshot/'reports/report.html')
    print('Operations:',len(result['operations']),'| blocking findings:',len(result['blockers']),'| actionable decisions:',len(result.get('questions',[])))
    for stage,sc in result.get('conflicts',{}).items():
        c=sc.get('coverage',{})
        if c:print(f"Policy screening [{stage}]: resolved={c['resolved_entries']} | override-evaluated={c['override_evaluated_entries']} | changed effect={c['override_changed_effect_entries']} | unresolved={c['unknown_entries']}")
        if c.get('selected_version_resolution_counts') and log_level!='summary':print('  Version evidence: '+', '.join(f'{k}={v}' for k,v in c['selected_version_resolution_counts'].items()))
    if result.get('version_relocations'):print('Verified version relocation catalogs:',len(result['version_relocations']),'(live version verification pending)')
    print('Strategies:', ', '.join(f'{k}={v}' for k,v in sorted(Counter(c['action'] for c in result.get('changes',[])).items())) or '(none)')
    if result.get('access_proposals'):
        print('Proposed privileged access changes (whole-plan approval pending):')
        for c in result['access_proposals']:
            print('  '+c['action']+' | '+c['role_name']+' | '+(c.get('operation_id') or 'NO_WRITE')+' | '+c['assignment_scope_after'])
    if log_level in ('verbose','trace'):
        roles_by_op={c.get('operation_id'):c['role_name'] for c in result.get('access_proposals',[]) if c.get('operation_id')}
        for o in result['operations']:
            props=(o.get('body') or {}).get('properties',{});name=roles_by_op.get(o['id']) or props.get('displayName') or props.get('roleName') or o['resource_id'].rsplit('/',1)[-1]
            print(f"  {o['id']} | {o['phase']} | {o['kind']} | {name} | depends on: {', '.join(o['depends_on']) or '-'}")
    for line in terminal_issues(result,log_level): print(line)
    if result.get('deferred_question_count'):print('Deferred supported choices:',result['deferred_question_count'],'| administrative choices available for explicit review:',len(result.get('deferred_questions',[])))
    if result.get('deferred_questions'):print('Record eligible choices without waiving technical blockers: python3 main.py resolve --include-deferred --snapshot',snapshot)
    if any(q['kind'] in ('OUTGOING_ADMIN_ACCESS','INCOMING_ADMIN_ACCESS','OBSERVED_PRIVILEGED_GRANT') for q in result.get('questions',[])+result.get('deferred_questions',[])):
        print('Review exact access preservation and intended inheritance together: python3 main.py resolve --preserve-access --snapshot',snapshot)
    print('Structured blocker evidence:',snapshot/'blocker-details.json')
    print('Planning trace:',snapshot/'planning-log.txt')
    if (snapshot/'collection-log.json').exists():print('Collection timing / retry log:',snapshot/'collection-log.json')
    if result.get('questions'):
        print('To resolve supported choices: python3 main.py resolve --snapshot',snapshot)
    print('Azure writes: NONE')


def maybe_prompt(snapshot,result,non_interactive=False,log_level="verbose",include_deferred=False):
    if non_interactive or not sys.stdin.isatty() or (result['status']!='DECISION_REQUIRED' and not (include_deferred and result.get('deferred_questions'))): return result
    from src.decisions import prompt_inputs
    from src.plan_report import plan_snapshot
    for _ in range(32):
        if result['status']!='DECISION_REQUIRED' and not (include_deferred and result.get('deferred_questions')):break
        try: inputs=prompt_inputs(result,include_deferred=include_deferred)
        except (EOFError,KeyboardInterrupt):
            print('\nDecision input cancelled; saved plan remains unchanged.');return result
        if inputs==result['decision_inputs']:break
        result=plan_snapshot(snapshot,decisions=inputs,log_level=log_level)
    return result


def main():
    os.umask(0o077)
    if len(sys.argv)>1 and sys.argv[1]=='report':
        from src.compiler import load,read,governance_signature
        from src.review import digest
        from src.plan_report import render_plan_report
        cp=argparse.ArgumentParser(description='Render a historical V4.13/V4.19/V4.20-engine saved plan; no Azure calls or replanning')
        cp.add_argument('--snapshot',type=Path,required=True)
        a=cp.parse_args(sys.argv[2:])
        try:
            saved=read(a.snapshot/'saved-plan.json');bundle=load(a.snapshot)
            if saved.get('engine_version') not in ('4.13','4.19','4.20') or saved.get('schema_version')!=3:
                raise ValueError('Historical report requires a V4.13, V4.19 or V4.20 engine saved plan; otherwise use plan --snapshot or a fresh collection.')
            if saved.get('operation_fingerprint')!=digest({k:v for k,v in saved.items() if k!='operation_fingerprint'}) or saved.get('baseline_signature')!=governance_signature(bundle) or saved.get('decision_inputs',{}).get('context',{}).get('snapshot_timestamp')!=bundle['metadata']['timestamp']:
                raise ValueError('Saved plan fingerprint or baseline differs; do not present mismatched evidence.')
            if saved.get('execution_enabled') is not False or not saved.get('approval','').startswith('NOT_APPROVED'):
                raise ValueError('Unexpected execution or approval state in a read-only plan.')
            target=a.snapshot/'reports/report-v4.20.html'
            render_plan_report(target,bundle,saved,a.snapshot,historical=True)
            print('Historical report:',target);print('Saved plan unchanged. No fresh safety check. Azure writes: NONE');return 0
        except Exception as exc:
            emit(diagnostic('historical-report',exc));return 2
    if len(sys.argv)>1 and sys.argv[1]=='explain':
        from src.compiler import load,read
        from src.issue_report import issue_details
        from src.guided_log import terminal_issues
        cp=argparse.ArgumentParser(description='Explain a saved historical plan offline; no Azure calls or writes')
        cp.add_argument('--snapshot',type=Path,required=True)
        cp.add_argument('--log-level',choices=['verbose','summary','trace'],default='verbose')
        a=cp.parse_args(sys.argv[2:])
        try:
            saved=read(a.snapshot/'saved-plan.json');bundle=load(a.snapshot)
            saved['blocker_details']=issue_details(bundle,saved)
            print('Historical plan (not a fresh safety check):',saved['status'])
            for line in terminal_issues(saved,a.log_level):print(line)
            print('Azure writes: NONE');return plan_exit(saved)
        except Exception as exc:
            emit(diagnostic('explain',exc));return 2
    if len(sys.argv)>1 and sys.argv[1] in ('compile','approve','preflight'):
        from src.compiler import load, read, write, compile_plan, accept_approval, check_fresh
        from src.review_ui import render_compiled
        cmd=sys.argv[1]
        cp=argparse.ArgumentParser(description='Offline operation preparation; never writes to Azure')
        cp.add_argument('--snapshot',type=Path,required=True)
        cp.add_argument('--decisions',type=Path,required=True)
        if cmd in ('approve','preflight'): cp.add_argument('--approval',type=Path,required=True)
        if cmd=='preflight': cp.add_argument('--fresh-snapshot',type=Path,required=True)
        a=cp.parse_args(sys.argv[2:])
        try:
            baseline=load(a.snapshot)
            result=compile_plan(baseline,read(a.decisions))
            if cmd in ('approve','preflight'):
                result=accept_approval(result,read(a.approval))
            if cmd=='preflight': result=check_fresh(result,baseline,load(a.fresh_snapshot))
            out=Path('snapshots')/(cmd+'-'+datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S-%f'))
            out.mkdir(parents=True,exist_ok=False)
            write(out/'execution-plan.json',result)
            write(out/'expected-state.json',result['expected'])
            render_compiled(out,result)
            print('Status:',result['status']); print('Report:',out/'report.html'); print('Azure writes: NONE')
            return 2 if result['blockers'] else 0
        except Exception as exc:
            emit(diagnostic(cmd,exc));return 2
    if len(sys.argv)>1 and sys.argv[1]=='apply':
        from src.compiler import load,read
        from src.autoplan import rehearse
        cp=argparse.ArgumentParser(description='Rehearse a saved plan; no Azure writes supported')
        cp.add_argument('--plan',type=Path,required=True)
        cp.add_argument('--snapshot',type=Path,help='Baseline directory, defaults to plan parent')
        cp.add_argument('--fresh-snapshot',type=Path)
        cp.add_argument('--dry-run',action='store_true',required=True)
        a=cp.parse_args(sys.argv[2:])
        try:
            result=rehearse(read(a.plan),load(a.snapshot or a.plan.parent),load(a.fresh_snapshot) if a.fresh_snapshot else None)
            print('Status:',result['status']);print('Azure writes: NONE');print('Fresh snapshot matches:',result['fresh_snapshot_matches'])
            for o in result['operations']: print(o['id'],o['phase'],o['method'],o['resource_id'])
            print('Transition rehearsal:',result['transition_rehearsal']['status'])
            for row in result['transition_rehearsal']['trace']: print('  ',row['step'],row['parent'],row['counts'])
            print('Actual apply disabled; global approval, live checks and executor still required.')
            return 0
        except Exception as exc:
            emit(diagnostic('apply-dry-run',exc));return 2
    if len(sys.argv)>1 and (sys.argv[1]=='resolve' or (sys.argv[1]=='plan' and any(x=='--snapshot' or x.startswith('--snapshot=') for x in sys.argv))):
        from src.plan_report import plan_snapshot
        cp=argparse.ArgumentParser(description='Build automatic preservation plan from private inventory snapshot')
        cp.add_argument('--snapshot',type=Path,required=True)
        cp.add_argument('--profile',type=Path,help='Versioned JSON profile; changing profile requires reset')
        cp.add_argument('--decisions',type=Path,help='Explicit exported resolution inputs')
        cp.add_argument('--include-deferred',action='store_true',help='Explicitly review eligible administrative choices even while unrelated blockers remain')
        cp.add_argument('--preserve-access',action='store_true',help='Review all currently eligible exact access preservation and inheritance choices together; requires interactive authorization')
        cp.add_argument('--reset-decisions',action='store_true',help='Discard prior choices and restore preservation defaults')
        cp.add_argument('--non-interactive',action='store_true',help='Never prompt; use exported decision inputs')
        cp.add_argument('--log-level',choices=['verbose','summary','trace'],default='verbose',help='Terminal detail; full logs always saved')
        a=cp.parse_args(sys.argv[2:])
        if a.reset_decisions and a.decisions: cp.error('--reset-decisions and --decisions are mutually exclusive')
        if a.preserve_access and (a.decisions or a.non_interactive or not sys.stdin.isatty()): cp.error('--preserve-access requires an interactive terminal and cannot be combined with --decisions or --non-interactive')
        from src.compiler import read
        try:
            result=plan_snapshot(a.snapshot,profile=read(a.profile) if a.profile else None,decisions=read(a.decisions) if a.decisions else None,reset=a.reset_decisions,log_level=a.log_level)
            if a.preserve_access:
                from src.decisions import preserve_access_inputs
                try: inputs=preserve_access_inputs(result)
                except (EOFError,KeyboardInterrupt): inputs=result['decision_inputs'];print('Access review cancelled; no decisions recorded.')
                if inputs!=result['decision_inputs']:result=plan_snapshot(a.snapshot,decisions=inputs,log_level=a.log_level)
            else:
                result=maybe_prompt(a.snapshot,result,a.non_interactive or bool(a.decisions),a.log_level,a.include_deferred)
            show_plan(a.snapshot,result,a.log_level)
            return plan_exit(result)
        except Exception as exc:
            emit(diagnostic('plan-resolution',exc));return 2
    if len(sys.argv)>1 and sys.argv[1]=='review-plan':
        from src.planner import offline_plan
        cp=argparse.ArgumentParser(description='Legacy V4.2 per-object review workflow')
        cp.add_argument('--snapshot',type=Path,required=True)
        a=cp.parse_args(sys.argv[2:]);out=Path('snapshots')/('review-plan-'+datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S-%f'))
        try: rc=offline_plan(a.snapshot,out)
        except Exception as exc:
            emit(diagnostic('review-plan',exc));return 2
        print('Report:',out/'report.html');return rc
    if len(sys.argv)>1 and sys.argv[1]=='compare':
        cp=argparse.ArgumentParser(description='Offline before/after comparison')
        cp.add_argument('--before',type=Path,required=True)
        cp.add_argument('--after',type=Path,required=True)
        cp.add_argument('--output-dir',type=Path,default=Path('snapshots'))
        a=cp.parse_args(sys.argv[2:])
        if a.output_dir.resolve().is_relative_to(Path.cwd().resolve()) and not a.output_dir.resolve().is_relative_to((Path.cwd()/'snapshots').resolve()): cp.error('Use snapshots/ or external directory')
        out=a.output_dir/('comparison-'+datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S-%f'))
        try: rc=compare(a.before,a.after,out)
        except Exception as exc:
            emit(diagnostic('compare',exc));return 2
        print('Report:',out/'report.html');return rc
    parser = argparse.ArgumentParser(description='Azure subscription migration V4.20: deterministic plan and apply rehearsal')
    parser.add_argument('command', choices=['inventory','plan'])
    parser.add_argument('--management-group', '--source-management-group', dest='management_group')
    parser.add_argument('--full-topology', action='store_true',help='Collect the visible tenant hierarchy even when a saved request limits discovery')
    parser.add_argument('--topology-root', help='Accessible MG used for lightweight topology')
    parser.add_argument('--subscription', type=uuid.UUID)
    parser.add_argument('--target-management-group')
    parser.add_argument('--observed-only', action='store_true', help='Capture current MG without a hypothetical move; set target equal to current MG')
    parser.add_argument('--expected-tenant', type=uuid.UUID)
    parser.add_argument('--request',type=Path,help='Versioned JSON migration request (four IDs, optional topology root, workers and inline profile)')
    parser.add_argument('--workers', type=int, choices=range(1,9))
    parser.add_argument('--log-level',choices=['verbose','summary','trace'],default='verbose',help='Terminal detail; full logs always saved')
    parser.add_argument('--summary-only', action='store_true')
    parser.add_argument('--output-dir', type=Path, default=Path('snapshots'))
    parser.add_argument('--profile',type=Path,help='Versioned planning profile JSON')
    parser.add_argument('--non-interactive',action='store_true',help='Never prompt; emit actionable issues for offline resolution')
    args = parser.parse_args()
    from src.request import normalize_request
    from src.compiler import read,write
    from src.profile import normalize_profile
    request=None
    try:
        if args.request:
            if args.command!='plan' or args.observed_only or args.summary_only or any(x is not None for x in (args.management_group,args.subscription,args.target_management_group,args.expected_tenant,args.topology_root,args.workers,args.profile)):
                raise ValueError('--request is a standalone plan input; do not combine it with scope, worker or profile flags')
            request=normalize_request(read(args.request))
            args.management_group=request['source_management_group'];args.subscription=uuid.UUID(request['subscription']);args.target_management_group=request['target_management_group'];args.expected_tenant=uuid.UUID(request['tenant']);args.topology_root=request['topology_root'];args.workers=request['workers']
        elif not all((args.management_group,args.subscription,args.target_management_group,args.expected_tenant)):
            raise ValueError('Specify --source-management-group, --subscription, --target-management-group and --expected-tenant, or --request')
        args.workers=args.workers if args.workers is not None else 4
    except Exception as exc:parser.error(str(exc))
    for flag,value in (('--source-management-group',args.management_group),('--target-management-group',args.target_management_group),('--topology-root',args.topology_root)):
        if value is not None and (not re.fullmatch(r'[A-Za-z0-9_.()-]{1,90}',value) or value.upper().startswith(('EXACT_','YOUR_','REPLACE_','PLACEHOLDER')) or value.upper() in ('SOURCE_MG_ID','TARGET_MG_ID','TOPOLOGY_ROOT')):
            parser.error(flag+' must be an actual Management Group ID, not a placeholder or empty value')
    if args.command=='plan' and (args.observed_only or args.summary_only): parser.error('plan requires a prospective move and detailed compliance collection')
    if args.output_dir.resolve().is_relative_to(Path.cwd().resolve()) and not args.output_dir.resolve().is_relative_to((Path.cwd() / 'snapshots').resolve()):
        parser.error('Use snapshots/ or an output directory outside this repository')
    from src.profile import normalize_profile
    from src.compiler import read
    try:
        profile=normalize_profile(request['profile'] if request else read(args.profile) if args.profile else None)
        if args.full_topology:
            if args.command!='plan' or (args.topology_root and not request):
                parser.error('--full-topology requires plan and cannot be combined with --topology-root')
            args.topology_root=None
            profile['discover_branch_children']=True
            if request:
                request.update(topology_root=None,profile=profile)
        if args.command=='plan' and request is None:request=normalize_request(dict(tenant=str(args.expected_tenant),subscription=str(args.subscription),source_management_group=args.management_group,target_management_group=args.target_management_group,topology_root=args.topology_root,workers=args.workers,profile=profile))
        if profile['allowed_target_management_groups'] and args.target_management_group.lower() not in profile['allowed_target_management_groups']: raise ValueError('Target excluded by planning profile')
    except Exception as exc: parser.error(str(exc))
    client = AzureClient()
    try:
        if client.get_account()['tenantId'].lower() != str(args.expected_tenant):
            raise ValueError('Unexpected tenant; no inventory started')
    except Exception as exc:
        emit(diagnostic('tenant-validation',exc));return 2
    os.umask(0o077)
    out = args.output_dir / datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S-%f')
    inv = FocusedInventory(client, out, args.workers, not args.summary_only)
    inv.log_level=args.log_level
    inv.auto_mode = not args.observed_only
    inv.planning_profile = profile
    if request:inv.save('migration-request.json',request)
    inv.run_focused(args.management_group, str(args.subscription), args.target_management_group, str(args.expected_tenant), observed_only=args.observed_only, topology_root=args.topology_root)
    print('Snapshot:', out)
    if (out/'collection-log.json').exists():print('Collection timing / retry log:',out/'collection-log.json')
    if inv.errors:print('Detailed collection errors:',out/'errors.json')
    print('Status:', 'FAILED' if inv.analysis is None else 'PARTIAL' if inv.errors else 'COMPLETE (visible scope projection only)')
    print('Report:', out / 'reports/report.html')
    if inv.auto_mode and (out/'saved-plan.json').exists():
        from src.compiler import read
        try:
            result=read(out/'saved-plan.json')
            result=maybe_prompt(out,result,args.non_interactive,args.log_level)
            show_plan(out,result,args.log_level)
            return plan_exit(result)
        except Exception as exc:
            emit(diagnostic('plan-resolution',exc));return 2
    return 2 if inv.errors or inv.auto_mode else 0


if __name__ == '__main__':
    raise SystemExit(main())

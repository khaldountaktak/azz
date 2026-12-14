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


def main():
    os.umask(0o077)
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
            print('Actual apply disabled; global approval, live checks and executor still required.')
            return 0
        except Exception as exc:
            emit(diagnostic('apply-dry-run',exc));return 2
    if len(sys.argv)>1 and sys.argv[1]=='plan' and '--snapshot' in sys.argv:
        from src.plan_report import plan_snapshot
        cp=argparse.ArgumentParser(description='Build automatic preservation plan from private inventory snapshot')
        cp.add_argument('--snapshot',type=Path,required=True)
        a=cp.parse_args(sys.argv[2:])
        try:
            result=plan_snapshot(a.snapshot)
            print('Status:',result['status']);print('Saved plan:',a.snapshot/'saved-plan.json');print('Report:',a.snapshot/'reports/report.html')
            return 2 if result['blockers'] else 0
        except Exception as exc:
            emit(diagnostic('plan',exc));return 2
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
    parser = argparse.ArgumentParser(description='Azure subscription migration V4.3: read-only plan and apply rehearsal')
    parser.add_argument('command', choices=['inventory','plan'])
    parser.add_argument('--management-group', '--source-management-group', dest='management_group', required=True)
    parser.add_argument('--topology-root', help='Accessible MG used for lightweight topology')
    parser.add_argument('--subscription', required=True, type=uuid.UUID)
    parser.add_argument('--target-management-group', required=True)
    parser.add_argument('--observed-only', action='store_true', help='Capture current MG without a hypothetical move; set target equal to current MG')
    parser.add_argument('--expected-tenant', required=True, type=uuid.UUID)
    parser.add_argument('--workers', type=int, choices=range(1,9), default=4)
    parser.add_argument('--summary-only', action='store_true')
    parser.add_argument('--output-dir', type=Path, default=Path('snapshots'))
    args = parser.parse_args()
    for flag,value in (('--source-management-group',args.management_group),('--target-management-group',args.target_management_group),('--topology-root',args.topology_root)):
        if value is not None and (not re.fullmatch(r'[A-Za-z0-9_.()-]{1,90}',value) or value.upper().startswith(('EXACT_','YOUR_','REPLACE_','PLACEHOLDER')) or value.upper() in ('SOURCE_MG_ID','TARGET_MG_ID','TOPOLOGY_ROOT')):
            parser.error(flag+' must be an actual Management Group ID, not a placeholder or empty value')
    if args.command=='plan' and (not args.topology_root or args.observed_only or args.summary_only): parser.error('plan requires --topology-root, a prospective move and detailed compliance collection')
    if args.output_dir.resolve().is_relative_to(Path.cwd().resolve()) and not args.output_dir.resolve().is_relative_to((Path.cwd() / 'snapshots').resolve()):
        parser.error('Use snapshots/ or an output directory outside this repository')
    client = AzureClient()
    try:
        if client.get_account()['tenantId'].lower() != str(args.expected_tenant):
            raise ValueError('Unexpected tenant; no inventory started')
    except Exception as exc:
        emit(diagnostic('tenant-validation',exc));return 2
    os.umask(0o077)
    out = args.output_dir / datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S-%f')
    inv = FocusedInventory(client, out, args.workers, not args.summary_only)
    inv.auto_mode = not args.observed_only
    inv.run_focused(args.management_group, str(args.subscription), args.target_management_group, str(args.expected_tenant), observed_only=args.observed_only, topology_root=args.topology_root)
    print('Snapshot:', out)
    print('Status:', 'FAILED' if inv.analysis is None else 'PARTIAL' if inv.errors else 'COMPLETE (visible scope projection only)')
    print('Report:', out / 'reports/report.html')
    if inv.auto_mode and (out/'saved-plan.json').exists():
        from src.compiler import read
        result=read(out/'saved-plan.json');print('Plan status:',result['status']);print('Saved plan:',out/'saved-plan.json')
        return 2 if result['blockers'] else 0
    return 2 if inv.errors or inv.auto_mode else 0


if __name__ == '__main__':
    raise SystemExit(main())

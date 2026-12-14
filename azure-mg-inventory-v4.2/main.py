import argparse
import sys
from src.comparator import compare
from src.diagnostics import diagnostic, emit
import os
import uuid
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
    if len(sys.argv)>1 and sys.argv[1]=='plan':
        from src.planner import offline_plan
        cp=argparse.ArgumentParser(description='Offline review-only migration planner')
        cp.add_argument('--snapshot', type=Path, required=True)
        a=cp.parse_args(sys.argv[2:])
        out=Path('snapshots')/('plan-'+datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S-%f'))
        try: rc=offline_plan(a.snapshot,out)
        except Exception as exc:
            emit(diagnostic('plan',exc));return 2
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
    parser = argparse.ArgumentParser(description='Read-only Azure governance inventory V4.2')
    parser.add_argument('command', choices=['inventory'])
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
    inv.run_focused(args.management_group, str(args.subscription), args.target_management_group, str(args.expected_tenant), observed_only=args.observed_only, topology_root=args.topology_root)
    print('Snapshot:', out)
    print('Status:', 'FAILED' if inv.analysis is None else 'PARTIAL' if inv.errors else 'COMPLETE (visible scope projection only)')
    print('Report:', out / 'reports/report.html')
    return 2 if inv.errors else 0


if __name__ == '__main__':
    raise SystemExit(main())

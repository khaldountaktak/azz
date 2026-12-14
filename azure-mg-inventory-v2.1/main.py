import argparse
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from src.azure_client import AzureClient
from src.focused import FocusedInventory


def main():
    parser = argparse.ArgumentParser(description='Read-only Azure governance inventory V2.1')
    parser.add_argument('command', choices=['inventory'])
    parser.add_argument('--management-group', '--source-management-group', dest='management_group', required=True)
    parser.add_argument('--subscription', required=True, type=uuid.UUID)
    parser.add_argument('--target-management-group', required=True)
    parser.add_argument('--expected-tenant', required=True, type=uuid.UUID)
    parser.add_argument('--workers', type=int, choices=range(1,9), default=4)
    parser.add_argument('--summary-only', action='store_true')
    parser.add_argument('--output-dir', type=Path, default=Path('snapshots'))
    args = parser.parse_args()
    if args.output_dir.resolve().is_relative_to(Path.cwd().resolve()) and not args.output_dir.resolve().is_relative_to((Path.cwd() / 'snapshots').resolve()):
        parser.error('Use snapshots/ or an output directory outside this repository')
    client = AzureClient()
    if client.get_account()['tenantId'].lower() != str(args.expected_tenant):
        raise SystemExit('Unexpected tenant; no inventory started')
    os.umask(0o077)
    out = args.output_dir / datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S-%f')
    inv = FocusedInventory(client, out, args.workers, not args.summary_only)
    inv.run_focused(args.management_group, str(args.subscription), args.target_management_group, str(args.expected_tenant))
    print('Snapshot:', out)
    print('Status:', 'FAILED' if inv.analysis is None else 'PARTIAL' if inv.errors else 'COMPLETE (visible scope projection only)')
    print('Report:', out / 'reports/migration-impact.html')
    return 2 if inv.errors else 0


if __name__ == '__main__':
    raise SystemExit(main())

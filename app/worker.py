"""Opt-in offline scheduler. Never fetches target assets or submits reports."""
import argparse
import time

from .main import process_queued, connect
from .operations import get_settings
from .inbox import ingest_folder, inbox_directory


def tick(force: bool = False) -> dict:
    with connect() as c:
        settings = get_settings(c)
    result = {'imported': 0, 'processed': 0, 'new_findings': 0, 'duplicates': 0}
    if force or settings['auto_process']:
        if settings['watch_inbox']:
            result.update(ingest_folder())
        result.update(process_queued('worker'))
    return result


def main():
    p = argparse.ArgumentParser(description='Local, offline evidence-review worker; no target network traffic')
    p.add_argument('--interval', type=int, default=60, help='Polling interval, min 30 seconds')
    p.add_argument('--once', action='store_true', help='Process inbox once regardless of automation toggle')
    args = p.parse_args()
    if not args.once and args.interval < 30:
        p.error('Interval must be >= 30 seconds')
    print(f'Offline worker active. Incoming folder: {inbox_directory()}', flush=True)
    print('No external target scanning or automatic report submissions are supported.', flush=True)
    try:
        while True:
            result = tick(force=args.once)
            if any(result.get(k) for k in ('imported', 'processed', 'new_findings')):
                print('Offline workflow:', result, flush=True)
            if args.once:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print('\nWorker stopped', flush=True)


if __name__ == '__main__':
    main()

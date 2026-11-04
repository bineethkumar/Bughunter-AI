"""Run approved offline queues periodically. NEVER initiates live assessments."""
from __future__ import annotations
import argparse
import time
from . import schedules
from . import main as application

def tick(now: int | None = None) -> dict:
    with application.connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        job=schedules.claim(conn,now=now)
    if job is None:
        return {"state":"idle"}
    if job["paused"]:
        with application.connect() as conn:
            return schedules.finish(conn,job,None,"Paused for program policy")
    try:
        result=application.process_queued("worker",job["artifact_ids"]) if job["artifact_ids"] else {
            "processed":0,"new_findings":0
        }
        state="Completed"
    except Exception:
        result=None
        state="Failed; inspect local server logs"
    with application.connect() as conn:
        return schedules.finish(conn,job,result,state)

def main():
    parser=argparse.ArgumentParser(description="Bounded offline evidence scheduler; no target network requests")
    parser.add_argument("--once",action="store_true")
    parser.add_argument("--poll-seconds",type=int,default=60)
    args=parser.parse_args()
    if args.poll_seconds < 30:
        parser.error("Poll must be at least 30 seconds")
    print("Running offline schedule worker. Live testing is never scheduled.",flush=True)
    try:
        while True:
            result=tick()
            if result.get("state")!="idle":
                print(result,flush=True)
            if args.once:
                break
            time.sleep(args.poll_seconds)
    except KeyboardInterrupt:
        print("Offline schedule worker stopped.",flush=True)

if __name__=="__main__":
    main()

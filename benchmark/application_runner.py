"""v6.2 isolated synthetic benchmark; no network requests or credentials."""
import argparse
import json
from pathlib import Path
from app.application_model import evaluate
FIXTURE=Path(__file__).parent / "fixtures" / "application_scenarios.json"

def run(path=FIXTURE):
    fixture=json.loads(Path(path).read_text(encoding="utf-8"))
    result=evaluate(fixture["model"],fixture["observations"])
    truth=set(fixture["truth"])
    ids={item["id"] for item in fixture["observations"]}
    if len(truth)!=len(fixture["truth"]) or not truth.issubset(ids):
        raise ValueError("Invalid independent ground truth fixture")
    predicted={item["id"] for item in result["results"] if item["outcome"]=="candidate"}
    tp=len(truth&predicted);fp=len(predicted-truth);fn=len(truth-predicted)
    result["metrics"]={"tp":tp,"fp":fp,"tn":len(ids-truth-predicted),"fn":fn,
       "precision":tp/(tp+fp) if tp+fp else None,
       "recall":tp/(tp+fn) if tp+fn else None,
       "inconclusive":result["counts"]["inconclusive"]}
    return result

def main():
    p=argparse.ArgumentParser();p.add_argument("--json",action="store_true")
    args=p.parse_args();output=run()
    if args.json:print(json.dumps(output,indent=2))
    else:
        for item in output["results"]:print(item["id"],item["outcome"],item["reason"])
        print("Metrics:",json.dumps(output["metrics"],indent=2))
if __name__=="__main__":main()

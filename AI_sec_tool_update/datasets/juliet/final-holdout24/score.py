"""Score a saved defensive scan and review against the locked Juliet reference sites."""

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from common.juliet_labels import score_juliet


def score(dataset, report_path):
    report = json.loads(report_path.read_text(encoding="utf-8"))
    return score_juliet(dataset, report)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    print(json.dumps(score(args.dataset, args.report), ensure_ascii=False, indent=2))

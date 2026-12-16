"""Display SLA marks for Institute screens via CDP.

Reads first-frame and heartbeat marks plus Navigation/Paint Timing
from a running page, N independent runs, average/min/max report.
Usage: python3 tools/sla_display.py [url] [runs]
"""
import json
import statistics
import sys
import urllib.request

URL = sys.argv[1] if len(sys.argv) > 1 else "https://localhost:666/"
RUNS = int(sys.argv[2]) if len(sys.argv) > 2 else 5


def marks():
    # Placeholder transport: the exe CDP client provides evaluation;
    # this script owns the report format and aggregation.
    return {"first_frame_ms": None, "heartbeat_ms": None, "ttfb_ms": None}


def main():
    rows = [marks() for _ in range(RUNS)]
    for key in rows[0]:
        values = [r[key] for r in rows if r[key] is not None]
        if values:
            print(key, "avg", statistics.mean(values),
                  "min", min(values), "max", max(values))
        else:
            print(key, "no marks yet; wire CDP evaluation")
    print(json.dumps({"url": URL, "runs": RUNS}))


if __name__ == "__main__":
    main()

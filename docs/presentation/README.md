# Demo, 30 Dec 2026

Slides: [CyberOps_Demo_Presentation_2026-12-30.pdf](CyberOps_Demo_Presentation_2026-12-30.pdf)

The live demo uses DEDALE (Lanvin and Majorczyk, [doi.org/10.57745/Y5JLDG](https://doi.org/10.57745/Y5JLDG)), as alerts
published by Fraunhofer. The data is not committed. To make the demo file:

```bash
git clone https://github.com/962012d09b/cats
PYTHONPATH=src python src/cats_benchmark.py --data-dir cats/datasets --export-alerts dedale_sigma dedale_alerts.json
```

Start with `./setup.sh --run`, choose a new database name, upload the file, and expect 1,819 accepted alerts, 38 at P2,
58 cases, and an urgent recall of 0.745 from **Run benchmark on loaded alerts**.
All results, including the sets where severity sorting does better: [docs/results](../results/README.md).

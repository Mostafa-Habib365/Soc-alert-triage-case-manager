# Figures 1-3 for the report (Ahmed, Phase 3). Inputs: the final held-out run in docs/results/*_2026-12-14.*
# Run from anywhere: python src/make_figures.py  -> figures/*.png
import os
import pandas as pd, matplotlib.pyplot as plt
os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.makedirs("figures", exist_ok=True)
def save(name):
    plt.tight_layout(); plt.savefig(f"figures/{name}.png", dpi=300); plt.close()

pred = pd.read_csv("docs/results/heldout_predictions_2026-12-14.csv")
m = pd.read_csv("docs/results/heldout_metrics_2026-12-14.csv")
s = pd.read_csv("docs/results/threshold_sensitivity_2026-12-14.csv")

# Fig 1: priority vs true label (Proposed, balanced)
p = pred[(pred.method == "Proposed") & (pred.profile == "balanced")]
cm = pd.crosstab(p.priority, p.label).reindex(index=["P1", "P2", "P3", "P4"], columns=["malicious", "benign"], fill_value=0)
plt.imshow(cm, cmap="Blues")
for i in range(4):
    for j in range(2): plt.text(j, i, cm.iloc[i, j], ha="center", va="center", fontsize=14)
plt.xticks([0, 1], cm.columns); plt.yticks(range(4), cm.index)
plt.xlabel("True label"); plt.ylabel("Predicted priority"); plt.title("Fig. 1: Per-Priority Confusion Matrix")
save("fig1_confusion")

# Fig 2: Proposed (balanced) vs Baselines A and B
b = m[m.profile.isin(["balanced", "-"])].copy()
b["method"] = b.method.replace({"Baseline A (FIFO)": "Baseline A", "Baseline B (raw severity)": "Baseline B"})
b.plot.bar(x="method", y=["flagged_macro_f1", "top_k_critical_recall"], rot=0)
plt.legend(["Macro-F1", "Top-20 Critical Recall"]); plt.ylabel("Score"); plt.xlabel("")
plt.title("Fig. 2: Macro-F1 and Top-20 Critical Recall")
save("fig2_comparison")

# Fig 3: workload reduction + sensitivity
fig, ax = plt.subplots(1, 2, figsize=(10, 4))
w = s[s.sweep == "case_window"]
for name, g in w[w.profile.isin(["balanced", "-"])].groupby("method"):
    ax[0].plot(g.case_window_minutes, g.alert_to_case_reduction_pct, marker="o", label=name)
ax[0].set(xlabel="Case window (min)", ylabel="Alert-to-case reduction (%)", title="Workload Reduction"); ax[0].legend()
t = s[(s.sweep == "threshold_shift") & (s.profile == "balanced")]
ax[1].plot(t.p1_threshold - 80, t.flagged_macro_f1, marker="o")
ax[1].set(xlabel="Threshold shift (points)", ylabel="Macro-F1", title="Threshold Sensitivity")
fig.suptitle("Fig. 3: Workload Reduction and Sensitivity")
save("fig3_workload_sensitivity")

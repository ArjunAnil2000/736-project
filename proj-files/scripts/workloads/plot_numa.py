import json, sys, os
HERE = os.path.dirname(os.path.abspath(__file__))
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
INK="#2b2b2b"; MUTED="#6b6b6b"; GRID="#e6e6e6"
plt.rcParams.update({"font.size":13,"font.family":"DejaVu Sans","axes.edgecolor":MUTED,"axes.labelcolor":INK,
    "xtick.color":INK,"ytick.color":MUTED,"axes.spines.top":False,"axes.spines.right":False})
POL=[("twolist","Two-list LRU","#2f5d94"),("s4fifo_k24","S4-FIFO (k = 24)","#4c9a6a"),
     ("mglru_dev","MGLRU-dev","#d18f2c"),("fmr_r24.3","FMR (ratio 24.3)","#b5507a")]
def load(fn,metric):
    rs=[json.loads(l) for l in open(fn) if l.strip()]
    acc={}
    for r in rs: acc.setdefault((r["label"],r["cgroup_bytes"]),[]).append(r["fio"][metric])
    import statistics as st
    return {k:(st.mean(v), st.stdev(v) if len(v)>1 else 0.0) for k,v in acc.items()}
panels=[(os.path.join(HERE,"results","trace_numa.jsonl"),"bw_MiBps","(a) Baleen trace (mean of 3 runs, ±1 s.d.)",[512,1024,2048],"MiB/s"),
        (os.path.join(HERE,"results","ssdhdd_numa.jsonl"),"iops","(b) Synthetic fio (1 run)",[64,128,256],"IOPS")]
fig,axes=plt.subplots(1,2,figsize=(12,4.6),sharey=True)
W=0.2
for ax,(fn,met,title,sizes,unit) in zip(axes,panels):
    d=load(fn,met)
    for i,(lab,name,c) in enumerate(POL):
        xs=[g+(i-1.5)*W for g in range(3)]
        vals=[100*(d[(lab,s<<20)][0]/d[("default",s<<20)][0]-1) for s in sizes]
        errs=[100*d[(lab,s<<20)][1]/d[("default",s<<20)][0] for s in sizes]
        ax.bar(xs,vals,W-0.03,color=c,label=name,zorder=3,
               yerr=errs if any(errs) else None,error_kw=dict(ecolor=INK,elinewidth=1,capsize=2.5))
        for x,v in zip(xs,vals):
            ax.text(x,v+(2.2 if v>=0 else -2.2),f"{v:+.0f}",ha="center",va="bottom" if v>=0 else "top",fontsize=10.5,color=INK)
    ax.axhline(0,color=INK,lw=1.2,zorder=4)
    ax.set_xticks(range(3))
    ax.set_xticklabels([f"{s if s<1024 else s//1024} {'MB' if s<1024 else 'GB'}\ndefault {d[('default',s<<20)][0]:,.0f} {unit}" for s in sizes],fontsize=11.5)
    ax.yaxis.grid(True,color=GRID,lw=0.8); ax.set_axisbelow(True)
    ax.set_title(title,fontsize=14,color=INK,loc="left",fontweight="bold")
    ax.set_ylim(-60,58)
axes[0].set_ylabel("Throughput vs. default (%)")
h,l=axes[0].get_legend_handles_labels()
fig.legend(h,l,loc="upper center",ncol=4,frameon=False,fontsize=12.5,bbox_to_anchor=(0.5,1.0))
fig.tight_layout(rect=(0,0,1,0.92))
for ext in ("png","pdf"): fig.savefig(os.path.join(HERE,"results",f"numa_relative.{ext}"),dpi=200)

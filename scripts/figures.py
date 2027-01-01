"""Regenerate vector plots and manuscript values from checked evidence."""
import json
import os
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator
from verify import validate

from check_propagation import validate_propagation
repeat_data = validate()
propagation = validate_propagation()
os.environ["SOURCE_DATE_EPOCH"] = "0"
data=json.loads(Path('public/evidence/summary.json').read_text())
times,batches,policies = [data[k] for k in ['times','batches','policies']]
out=Path('paper')
ink, blue, red = '#192b39','#006b79','#be411c'
plt.rcParams.update({'font.family':'DejaVu Sans','font.size':8,'axes.labelcolor':ink,'text.color':ink,'axes.edgecolor':'#94a2a9','axes.spines.top':False,'axes.spines.right':False,'xtick.color':ink,'ytick.color':ink,'pdf.fonttype':42})
fig,axes=plt.subplots(1,2,figsize=(5.5,2.5),layout='constrained')
for ax,field,title,unit in zip(axes,['batch','rate'],['A   Batch completion','B   Throughput'],['Milliseconds','Sessions per second']):
    x=list(range(len(batches)))
    y=[g[field]['p50'] for g in batches]
    error=[[abs(g[field][k]-v) for g,v in zip(batches,y)] for k in ('p25','p75')]
    ax.errorbar(x,y,yerr=error,color=blue,marker='o',capsize=4,lw=1.3,markersize=4)
    ax.set_xticks(x,[g['pairs'] for g in batches])
    ax.set(xlim=(-.3,3.3),xlabel='Concurrent pairs',ylabel=unit)
    ax.set_title(title,fontsize=9,loc='left',weight='bold')
    ax.set_ylim(bottom=0)
    ax.grid(axis='y',alpha=.24)
fig.savefig(out/'load.pdf')
plt.close(fig)
fig,axes=plt.subplots(1,2,figsize=(5.5,2.48),layout='constrained',sharey=True)
for ax,phase,title in zip(axes,['queued','pending'],['A   Revoked before entry','B   Revoked while pending']):
    for label,marker,color,p in zip(['Handshake','Entry','Release'],['o','^','x'],[ink,red,blue],policies):
        import csv
        with open('public/evidence/revocation.csv') as stream:
            subset=[r for r in csv.DictReader(stream) if r['phase']==phase and r['policy']==p['policy']]
        values=[sum(int(r['delivered']) for r in subset if int(r['queued'])==n)/8 for n in range(1,9)]
        ax.plot(range(1,9),values,label=label,color=color,marker=marker,lw=1.1,markersize=5 if marker=='^' else 4,markerfacecolor='white')
    ax.set(xlabel='Messages queued',xticks=range(1,9),ylim=(-.55,8.6),yticks=range(0,9,2))
    ax.grid(axis='y',alpha=.22)
    ax.set_title(title,loc='left',fontsize=9,weight='bold')
axes[0].legend(frameon=False,fontsize=7,loc='upper left',handlelength=1.2)
axes[0].set_ylabel('Messages delivered')
fig.savefig(out/'release.pdf')
plt.close(fig)
names=['Enrollment','Signed request','Mutual proof','Key establishment','Secure exchange','Close and verify','Handshake (2--4)','Full session (1--6)']
def table(rows):
    return ''.join(' & '.join([str(cell) if not isinstance(cell,float) else f'{cell:.3f}' for cell in row])+r' \\'+'\n' for row in rows)
(out/'timing.tex').write_text(table([[name]+[v[k] for k in ['p25','p50','p75','p95']] for name,v in zip(names,times.values())]))
(out/'policy.tex').write_text(table([[name,p['queued'],p['pending'],p['cost']['p50']]+[p['difference'][k] for k in ['p25','p50','p75']] for name,p in zip(['Handshake','Entry','Release'],policies)]))
(out/'load.tex').write_text(table([[b['pairs'],b['batch']['p50'],b['batch']['p95'],b['rate']['p50']] for b in batches]))
macros={k+pc:times[k][pc] for k in ['handshake','total'] for pc in ['p50','p95']}
(out/'values.tex').write_text(''.join('\\newcommand{\\'+k.replace('p50','Median').replace('p95','Tail')+'}{'+f'{v:.3f}'+'}\n' for k,v in macros.items()))

# Report the actual decisions separately from the fixed-trace sensitivity analysis.
one, two = propagation
def counts(group):
    return [group[policy][kind] for kind in ('late','withheld') for policy in ('cached','bounded')]

def paired_row(label, first, second):
    return [label]+[f'{a} / {b}' for a,b in zip(counts(first),counts(second),strict=True)]

rows = [paired_row(name,a,b) for name,a,b in zip(
    ['0 ms','20 ms','50 ms','Outage'], one['conditions'],two['conditions'],strict=True)]
(out/'delays.tex').write_text(table(rows) + '\\midrule\n' +
    table([paired_row('All',one['total'],two['total'])]))
fig,axes=plt.subplots(1,2,figsize=(5.5,2.45),layout='constrained', sharey=True)
for ax,run,title in zip(axes, propagation,['A   First run','B   Repeat']):
    x = [v['limit'] for v in run['replay']]
    for field,color,marker,name in [('late',red,'o','Late delivery'),('withheld',blue,'s','Valid withheld')]:
        ax.plot(x,[v[field] for v in run['replay']],label=name,color=color,marker=marker,
                lw=1.1,ms=3.5,mfc='white')
    ax.set(xlim=(1,84),ylim=(-6,248),xticks=[5,20,30,40,60,80],
           yticks=range(0,241,60),xlabel='Maximum age (ms, exclusive)')
    ax.axvline(30,color=ink,lw=.7,linestyle='--')
    ax.grid(axis='y',alpha=.23)
    ax.set_title(title,fontsize=9,loc='left',weight='bold')
axes[0].legend(frameon=False,fontsize=7,loc='upper right',handlelength=1.4)
axes[0].set_ylabel('Count out of 240')
fig.savefig(out/'sensitivity.pdf')
plt.close(fig)

def timing(folder):
    with (folder/'propagation.csv').open() as f:
        delta=sorted(int(r['check_us'])-int(r['target_ms'])*1000 for r in csv.DictReader(f))
    return [f'{delta[i]/1000:.3f}' for i in (239,455,479)]

root=Path('public/evidence')
numbers = dict(
    repeatHandshake=f"{repeat_data['times']['handshake']['p50']:.3f}",
    repeatTotal=f"{repeat_data['times']['total']['p50']:.3f}",
    repeatPaired=f"{repeat_data['policies'][2]['difference']['p50']:.3f}",
    firstPaired=f"{policies[2]['difference']['p50']:.3f}",
)
for run,folder,suffix in zip(propagation,[root,root/'repeat'],['First','Repeat']):
    for key,value in zip(['cacheLate','boundLate','cacheHeld','boundHeld'], counts(run['total'])):
        numbers[key+suffix]=value
    for key,value in zip(['slipMedian','slipTail','slipMax'],timing(folder)):
        numbers[key+suffix]=value
    n = run['total']
    difference = n['cached']['late'] - n['bounded']['late']
    extra = n['bounded']['withheld'] - n['cached']['withheld']
    if difference <= 0 or n['cached']['withheld']:
        raise ValueError("Review the manuscript cost analysis before interpreting this sample")
    numbers['break'+suffix] = f'{extra/difference:.2f}'
    numbers['avoided'+suffix] = difference
    for age,word in [(30,'Thirty'),(35,'Longer')]:
        point=next(item for item in run['replay'] if item['limit']==age)
        for key in ('late','withheld'):
            numbers[key+word+suffix]=point[key]
(out/'observations.tex').write_text(''.join(f'\\newcommand{{\\{k}}}{{{v}}}\n' for k,v in numbers.items()))

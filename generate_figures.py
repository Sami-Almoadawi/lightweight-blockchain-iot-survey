from pathlib import Path
from collections import Counter
import csv, math, json, re
from xml.etree.ElementTree import Element,SubElement,tostring
P=Path(__file__).parent
D=P; F=D/'figures';F.mkdir(exist_ok=True)
def records(name):return list(csv.DictReader((D/name).open(encoding='utf-8-sig')))
ink='#22384A';sea='#1F8075';blue='#2B5B84';amber='#AD620F';purple='#6D597A';coral='#B44E3A';slate='#4A5568';white='#FFFFFF';black=ink;gold=amber;palette=[blue,sea,amber,purple,coral,slate,'#427CA3']
def mixed(a,b,t):
 return '#'+''.join(f'{round(int(a[i:i+2],16)*(1-t)+int(b[i:i+2],16)*t):02X}' for i in [1,3,5])
from figure_math import segments
def plain(s):
 return ''.join({'&':r'\&','%':r'\%','_':r'\_','#':r'\#','$':r'\$', 'κ':r'$\kappa$','µ':r'$\mu$','×':r'$\times$','–':'--','→':r'$\to$','≤':r'$\leq$','≥':r'$\geq$','₀':r'$_0$'}.get(c,c) for c in s)
def esc(s):
 return ''.join('$'+part+'$' if ismath else plain(part) for ismath,part in segments(s))
class Drawing:
 def __init__(self,name,w,h):
  self.name,self.w,self.h=name,w,h;self.palette={};self.ops=[]
  self.svg=Element('svg',{'xmlns':'http://www.w3.org/2000/svg','width':f'{w}pt','height':f'{h}pt','viewBox':f'0 0 {w} {h}','role':'img','aria-label':name})
 def col(self,c):
  if c=='none':return c
  self.palette[c]='vf'+c[1:];return self.palette[c]
 def rect(self,x,y,w,h,fill=white,stroke='none',th=.55,rounding=0):
  self.ops.append(r'\path['+f'fill={self.col(fill)},draw={self.col(stroke)},line width={th}bp'+(f',rounded corners={rounding}bp' if rounding else '')+f'] ({x},{y}) rectangle ({x+w},{y+h});')
  SubElement(self.svg,'rect',{'x':str(x),'y':str(y),'width':str(w),'height':str(h),'fill':fill,'stroke':stroke,'stroke-width':str(th),'rx':str(rounding)})
 def boundary(self,x,y,w,h,fill,stroke):
  self.rect(x,y,w,h,fill,stroke,.85,5)
  self.ops[-1]=self.ops[-1].replace('rounded corners=', 'dash pattern=on 4bp off 2.1bp,rounded corners=')
  self.svg[-1].set('stroke-dasharray','4 2.1')
 def line(self,x,y,xx,yy,c=ink,th=.65,dash=False):
  self.ops.append(r'\draw['+f'{self.col(c)},line width={th}bp'+(',dash pattern=on 3bp off 2bp' if dash else '')+f'] ({x},{y}) -- ({xx},{yy});')
  att={'x1':str(x),'y1':str(y),'x2':str(xx),'y2':str(yy),'stroke':c,'stroke-width':str(th)}
  if dash:att['stroke-dasharray']='3 2'
  SubElement(self.svg,'line',att)
 def polygon(self,pts,c=ink):
  self.ops.append(r'\path[fill='+self.col(c)+',draw=none] '+' -- '.join(f'({x},{y})' for x,y in pts)+' -- cycle;')
  SubElement(self.svg,'polygon',{'points':' '.join(f'{x},{y}' for x,y in pts),'fill':c})
 def arrow(self,x,y,xx,yy,c=ink,back=False):
  self.line(x,y,xx,yy,c,.8)
  def head(x,y,xx,yy):
   a=math.atan2(yy-y,xx-x);u=math.cos(a);v=math.sin(a); self.polygon([(xx,yy),(xx-4*u-1.7*v,yy-4*v+1.7*u),(xx-4*u+1.7*v,yy-4*v-1.7*u)],c)
  head(x,y,xx,yy)
  if back:head(xx,yy,x,y)
 def dot(self,x,y,r,c,hollow=False):
  self.ops.append(r'\path[draw='+self.col(c)+',fill='+self.col(white if hollow else c)+f',line width=1bp] ({x},{y}) circle[radius={r}bp];')
  SubElement(self.svg,'circle',{'cx':str(x),'cy':str(y),'r':str(r),'fill':white if hollow else c,'stroke':c,'stroke-width':'1'})
 def txt(self,x,y,s,size=8,bold=False,c=ink,anchor='start',rot=False):
  anc={'start':'base west','middle':'base','end':'base east'}[anchor]
  self.ops.append(r'\node[anchor='+anc+',text='+self.col(c)+',inner sep=0pt,outer sep=0pt'+(',rotate=90' if rot else '')+r',font=\fontsize{'+str(size)+r'bp}{'+str(size+1)+r'bp}\selectfont'+(r'\bfseries' if bold else '')+f'] at ({x},{y}) '+'{'+esc(s)+'};')
  att={'x':str(x),'y':str(y),'text-anchor':anchor,'font-family':"Times New Roman, Liberation Serif, Nimbus Roman, serif",'font-weight':('bold' if bold else 'normal'),'font-size':str(size),'fill':c}
  if rot:att['transform']=f'rotate(-90 {x} {y})'
  SubElement(self.svg,'text',att).text=s
 def lines(self,x,y,lines,size=8,dy=11,c=ink,boldfirst=False):
  for i,line in enumerate(lines):self.txt(x,y+i*dy,line,size,boldfirst and i==0,c)
 def save(self):
  head='%\n'.join(r'\definecolor{'+v+'}{HTML}{'+c[1:]+'}' for c,v in self.palette.items())
  (F/(self.name+'.tex')).write_text(r'\begingroup'+'%\n'+head+'%\n'+r'\begin{tikzpicture}[x=1bp,y=-1bp]'+'\n'+r'\path[use as bounding box] (0,0) rectangle '+f'({self.w},{self.h});\n'+'\n'.join(self.ops)+'\n'+r'\end{tikzpicture}\endgroup'+'\n')
  (F/(self.name+'.svg')).write_bytes(tostring(self.svg,encoding='utf-8',xml_declaration=True))
  info[self.name]=[self.w,self.h]
info={'prisma':[500,336]}
# PRISMA is preserved as a versioned vector master. This script leaves both master files intact.
def heading(v,x,y,s):v.txt(x,y,s,9.7,True)
def center(v,x,y,s,sz=8.4,b=False,c=ink):v.txt(x,y,s,sz,b,c,'middle')
def soft(c,p=.115):return mixed(white,c,p)
def mini(v,x,y,w,h,title,sub,c):
 v.rect(x,y,w,h,white,soft(c,.58),.65,3)
 center(v,x+w/2,y+13,title,9,True,c)
 center(v,x+w/2,y+25,sub,8.2)
v=Drawing('search_profile',500,288)
qa=records('prisma_2020_audit_counts_20261211.csv');ns=[int(r['Count']) for r in qa]
heading(v,3,13,'(a) Share of 24,214 database exports');heading(v,253,13,'(b) Title and abstract exclusions')
v.line(245,19,245,116,'#CFD8DF',.5)
for i,(lab,n) in enumerate(zip(['IEEE Xplore','Scopus','Web of Science','ScienceDirect','arXiv API','Springer Nature Link','MDPI'],ns[:7])):
 y=28+13*i;v.txt(3,y,lab,8.3);v.rect(86,y-6.4,104*n/max(ns[:7]),5.3,palette[i]);v.txt(231,y,f'{100*n/24214:.1f}%',8.2,anchor='end')
for i,(lab,n) in enumerate(zip(['No qualifying optimization','Generic IoT-ledger report','No constrained workflow','Secondary study','No ledger mechanism'],[ns[16],ns[17],ns[14],ns[13],ns[15]])):
 y=28+16*i;v.txt(253,y,lab,8.3);v.rect(354,y-6.4,98*n/3104,5.4,palette[i]);v.txt(496,y,f'{n:,}',8.2,anchor='end')
v.line(3,118,496,118,'#C4D0D6',.65);heading(v,3,132,'(c) Publication year of screened records and coded core studies')
v.txt(3,146,'Year',8.3,True);v.txt(52,146,'Screened (14,309)',8.3,True,sea);v.txt(288,146,'Coded core (41)',8.3,True,amber)
v.line(3,150,496,150,'#D8E0E5',.45)
rr=records('year_distribution.csv')
for i,r in enumerate(rr):
 y=162+11.4*i;n=int(r['screened']);m=int(r['coded_core'])
 v.txt(3,y,r['year'],8.2)
 if n:v.rect(52,y-6.2,174*n/2697,5.4,sea)
 v.txt(264,y,f'{n:,}',8.1,anchor='end')
 if m:v.rect(288,y-6.2,168*m/14,5.4,amber)
 v.txt(494,y,str(m),8.1,anchor='end')
v.save()
v=Drawing('facets_evidence',500,378)
heading(v,3,12,'(a) Taxonomy of lightweight blockchain for IoT')
v.rect(148,18,204,22,soft(blue,.14),blue,.85,5);center(v,250,32,'Lightweight blockchain for IoT',9.1,True,ink)
v.line(250,40,250,49,slate,.75);v.line(63,49,437,49,slate,.75)
cols=[
 ('Architecture','Section 5',blue,['Gateway-assisted','Hierarchical (tiered)','Sharded','DAG-based ledger','Off-chain channels']),
 ('Consensus','Section 6',sea,['Proof-based: PoW','Stake: PoS, DPoS','Vote: PBFT, HotStuff','Crash-tolerant: Raft','Authority: PoA, PoAh','DAG weight: Tangle']),
 ('Data management','Sections 7.1–7.3',amber,['Light clients','Off-chain storage','On-chain hash anchors','Pruning, checkpoints']),
 ('Cryptography','Sections 7.4–7.5',purple,['ECC: ECDSA, Ed25519','Ascon AEAD and hash','Post-quantum: ML-DSA'])
]
for idx,(title,sec,c,items) in enumerate(cols):
 x=4+idx*124.5;w=118.5;cx=x+w/2
 v.arrow(cx,49,cx,58,c)
 v.rect(x,59,w,150,soft(c,.045),soft(c,.55),.7,4)
 v.rect(x,59,w,26,soft(c,.13),soft(c,.55),.5,4)
 center(v,cx,70,title,8.8,True,c);center(v,cx,81,sec,7.6,False,slate)
 for j,it in enumerate(items):
  iy=91+j*19
  v.rect(x+6,iy,w-12,15,soft(c,.10),soft(c,.38),.45,3)
  center(v,cx,iy+10.2,it,7.75,False,ink)
v.line(3,216,497,216,'#BFCCD2',.6)
ev=records('extraction.csv');grades='MTSO';colors=[amber,blue,purple,sea]
for start,title,k,cats in [(3,'(b) Primary domain','domain',['Mobility','Buildings','Supply chain','Healthcare','Energy','Cross-cutting']),(255,'(c) Primary technical facet','facet',['topology','admission','credential','storage','agreement'])]:
 heading(v,start,231,title);ct=Counter((r[k],r['ev']) for r in ev)
 for j,g in enumerate(['M','T','S','O','Total']):center(v,start+79+29*j,245,g,8.5,True)
 for i,cat in enumerate(cats):
  y=251+i*15;v.txt(start,y+10,cat[0].upper()+cat[1:],8.4)
  for j,g in enumerate(grades):
   n=ct[cat,g];cl=colors[j];v.rect(start+67+j*29,y,24,13,soft(cl,.04+.88*n/7),'#A0AFBA',.33,1)
   center(v,start+79+29*j,y+9.6,str(n),8.3,True,white if n>=6 else ink)
  center(v,start+195,y+10,str(sum(ct[cat,g] for g in grades)),8.4,True)
 v.line(start,342,start+214,342,slate,.5);v.txt(start,354,'All studies',8.4,True)
 for j,n in enumerate([4,20,6,11,41]):center(v,start+79+29*j,354,str(n),8.5,True)
v.txt(3,371,'M = physical MCU; T = other implementation; S = simulation; O = analytical or unresolved.',8.2);v.save()
v=Drawing('tiers',500,295)
# Three complete dashed rectangles. Each corridor outside the frames carries a directional label.
v.boundary(4,5,492,55,soft(amber,.075),amber)
v.txt(13,19,'Tier 3   Public anchor / cloud witness',9.5,True,amber)
mini(v,18,25,184,30,'Public anchor / cloud witness','Hourly batch commitment',amber)
mini(v,298,25,183,30,'Independent observers','Deadline check and inclusion evidence',purple)
v.arrow(204,40,296,40,slate);center(v,250,35,'observe',8)
v.boundary(4,91,492,104,soft(sea,.07),sea)
v.txt(13,105,'Tier 2   Edge consortium / gateways',9.5,True,sea)
v.line(112,60,112,76,amber,.9);v.arrow(112,76,112,60,amber)
v.line(112,76,251,76,amber,.9);v.line(251,76,251,91,amber,.9)
v.txt(260,74,'Rotating submitter',8.7,True,amber);v.txt(260,86,'Hourly quorum commitment',8.3)
v.line(68,126,431,126,sea,1.4);v.rect(161,109,181,14,soft(sea,.07));center(v,251,119,'3-of-4 BFT quorum',9,True,sea)
for i,letter in enumerate('ABCD'):
 x=16+121*i;v.line(x+51,126,x+51,137,sea,.8)
 v.rect(x,137,102,48,white,soft(sea,.68),.62,3)
 center(v,x+51,151,'Operator '+letter,9.3,True);center(v,x+51,164,'Signing key',8.1);center(v,x+51,176,'+ ciphertext replica',8.1)
v.boundary(4,233,492,57,soft(blue,.075),blue)
v.txt(13,246,'Tier 1   Constrained IoT devices',9.5,True,blue)
for x,title,sub in [(16,'Class 0/1/2 MCU nodes','Local sensing and control'),(177,'Origin-capable MCU','Ascon-128a + Ed25519'),(338,'Receipt-capable MCU','Verify inclusion and quorum')]:
 mini(v,x,251,146,32,title,sub,blue)
v.arrow(37,232,37,195,blue,True);v.txt(46,210,'Independent ingress A',8.8,True,blue);v.txt(46,222,'Separate router and gateway A',8.2)
v.line(265,233,265,220,purple,.85);v.line(265,220,188,220,purple,.85);v.arrow(188,220,188,195,purple);v.arrow(265,220,265,233,purple)
v.txt(277,210,'Independent ingress B',8.8,True,purple);v.txt(277,222,'Separate router and gateway B',8.2)
v.txt(491,246,'104 B upload / 401 B quorum receipt',8.2,True,blue,'end');v.save()
v=Drawing('trade',500,218);ben=records('tlb_iot_benchmark_results.csv')
heading(v,1,12,'(a) Radio profile');heading(v,171,12,'(b) Measured host latency');heading(v,341,12,'(c) Published MCU cycles')
v.txt(1,25,'Frames / energy (mJ, log scale)',8.1);v.txt(171,25,'Median & p95 (ms, log scale)',8.1);v.txt(341,25,'Per operation, millions of cycles',8.1)
v.line(162,19,162,153,'#C4D0D6',.55);v.line(333,19,333,153,'#C4D0D6',.55)
# Log scale in panel (b) from 0.1 ms to 3.0 ms: x = 190 + (log10(val)+1)/(log10(3)+1) * 130
def bx(val): return 190 + (math.log10(val)+1.0)/(math.log10(3.0)+1.0)*130.0
for xv,t in [(0.1,'0.1'),(0.5,'0.5'),(1.0,'1.0'),(3.0,'3.0')]:
 xx=bx(xv);v.line(xx,34,xx,140,'#D0D9DF',.45);center(v,xx,151,t,7.4)
for i,r in enumerate(ben):
 y=40+i*15;cl=blue if i<5 else purple
 v.txt(1,y+2,str(i+1),8,True);v.txt(22,y+2,r['frames_802154'],8.2,anchor='end')
 v.rect(28,y-4,72*math.log10(1+float(r['radio_energy_uj'])/500)/math.log10(1+26324.8/500),4.8,cl)
 v.txt(151,y+2,f"{float(r['radio_energy_uj'])/1000:.3g}",8.1,anchor='end')
 v.txt(171,y+2,str(i+1),8,True)
 xmed=bx(float(r['median_ms']));xp95=bx(float(r['p95_ms']))
 v.line(xmed,y,xp95,y,cl,1.35)
 v.dot(xmed,y,2.2,cl,hollow=False)
 v.dot(xp95,y,2.2,cl,hollow=True)
for j,(lab,n,c) in enumerate([('Ed25519 verify · Cortex-M4',.720,blue),('X25519 · MSP430X / 32-bit mul.',5.302,sea),('X25519 · MSP430X / 16-bit mul.',7.933,sea),('ML-DSA-44 verify · RP2040',5.497,purple)]):
 y=39+j*27;v.txt(341,y,lab,8.15);v.rect(341,y+3,97*n/8,5,c);v.txt(495,y+8,f'{n:.3g}',8.1,anchor='end')
v.line(1,158,497,158,'#B3C1CA',.6)
for i,s in enumerate(['1  Ascon-128a + Ed25519, implicit nonce','2  Ascon-128a + Ed25519, explicit nonce','3  Signed log, depth 5','4  Ed25519 quorum, depth 5','5  Ed25519 quorum, depth 11','6  Ascon-128a + ML-DSA-44 upload','7  ML-DSA-44 quorum, depth 5']):
 v.txt(1+168*(i//3),172+13*(i%3),s,8.2)
v.dot(341,182,2.1,ink,hollow=False);v.txt(347,185,'Median',8.1,True)
v.dot(392,182,2.1,ink,hollow=True);v.txt(398,185,'p95 (host)',8.1,True)
v.txt(337,199,'Bars in (c) use different chips and',7.9);v.txt(337,210,'operations; they are unpaired.',7.9);v.save()
v=Drawing('selection',500,109)
for x,y,w,h,label,sub,c in [(3,5,152,35,'Offline actuation?','Keep control on the endpoint.',blue),(174,5,152,35,'One trusted custodian?','Batch a private signed log.',sea),(345,5,151,35,'Independent validators?','Verify a BFT inclusion receipt.',purple)]:
 mini(v,x,y,w,h,label,sub,c)
v.arrow(156,23,172,23,slate);v.arrow(327,23,343,23,slate)
v.txt(4,55,'After the local control choice, select the audit path by who may certify it:',8.6)
for i,(name,sub,c) in enumerate([('Single operator','Witness batches if policy permits.',sea),('Independent organizations','Require separate ingress and keys.',purple),('Open participation','Check stake/ordering and finality.',amber)]):
 mini(v,3+i*171,65,151,34,name,sub,c)
v.save()
v=Drawing('taxonomy',500,71)
for i,(t,ls,c) in enumerate([('A. Committee formation',['Work, stake, identity, reputation','or hardware-backed membership.'],blue),('B. Agreement and finality',['Chain selection, BFT or CFT;','identify any DAG ordering rule.'],sea),('C. Fault and admission model',['Crash or Byzantine faults; open or','permissioned participation.'],purple)]):
 x=3+168*i;v.rect(x,5,158,60,soft(c,.08),soft(c,.55),.6,3);v.line(x+7,7,x+53,7,c,1.9);v.txt(x+7,23,t,8.9,True,c);v.lines(x+7,39,ls,8.15,12)
v.save()
(F/'dimensions.json').write_text(json.dumps(info,indent=2)+'\n')

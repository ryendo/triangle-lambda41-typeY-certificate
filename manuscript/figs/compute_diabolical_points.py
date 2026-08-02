#!/usr/bin/env python3
"""Locate diabolical points of the Dirichlet Laplacian on triangle shape space.

The triangle is conv{(0,0),(1,0),(x,y)}.  A P1 FEM on a fixed reference
triangle is used.  Interior degeneracies are detected by the Z2 Berry sign
around parameter-space cells, then refined by minimizing the adjacent gap.
Symmetry-boundary crossings are found by one-dimensional gap minimization.
"""
import os
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")

import argparse, json, multiprocessing as mp
import numpy as np
import scipy.sparse as sp
import scipy.sparse.linalg as sla
from scipy.optimize import minimize, minimize_scalar

SXX = SXY = SYY = MASS = None
NEV = None


def assemble(n):
    pts, idx = [], {}
    for j in range(n + 1):
        for i in range(n + 1 - j):
            idx[i, j] = len(pts)
            pts.append((i / n, j / n))
    pts = np.asarray(pts)
    tris = []
    for j in range(n):
        for i in range(n - j):
            tris.append((idx[i,j], idx[i+1,j], idx[i,j+1]))
            if i + j <= n - 2:
                tris.append((idx[i+1,j], idx[i+1,j+1], idx[i,j+1]))
    interior = {g:k for k,g in enumerate(
        q for (i,j),q in idx.items() if i > 0 and j > 0 and i+j < n)}
    rows=[]; cols=[]; xx=[]; xy=[]; yy=[]; mm=[]
    for tri in tris:
        p = pts[list(tri)]
        area = abs(np.linalg.det(np.c_[p[1]-p[0],p[2]-p[0]]))/2
        B = np.c_[np.ones(3), p]
        invB = np.linalg.inv(B)
        grads = invB[1:,:].T
        for a,ga in enumerate(tri):
            if ga not in interior: continue
            for b,gb in enumerate(tri):
                if gb not in interior: continue
                rows.append(interior[ga]); cols.append(interior[gb])
                xx.append(area*grads[a,0]*grads[b,0])
                xy.append(area*(grads[a,0]*grads[b,1]+grads[a,1]*grads[b,0]))
                yy.append(area*grads[a,1]*grads[b,1])
                mm.append(area*(2.0 if a==b else 1.0)/12.0)
    shape=(len(interior),len(interior))
    def mat(v): return sp.coo_matrix((v,(rows,cols)),shape=shape).tocsr()
    return mat(xx),mat(xy),mat(yy),mat(mm)


def xy_from_uv(theta, s):
    r0 = 0.5/np.cos(theta)
    r = r0 + s*(1-r0)
    return r*np.cos(theta), r*np.sin(theta)


def spectrum_xy(x, y, vecs=False):
    z = y*y
    K = (1+x*x/z)*SXX - (x/z)*SXY + (1/z)*SYY
    vals, vv = sla.eigsh(K, k=NEV, M=MASS, sigma=0.0, which="LM",
                         return_eigenvectors=True, tol=2e-10)
    q=np.argsort(vals); vals=vals[q]; vv=vv[:,q]
    return (vals,vv) if vecs else vals


def worker(uv):
    x,y=xy_from_uv(*uv)
    vals,v=spectrum_xy(x,y,True)
    return vals.astype(np.float64),v.astype(np.float32)


def relgap_xy(x,y,j):
    e=spectrum_xy(x,y,False)
    return float((e[j+1]-e[j])/(0.5*(e[j+1]+e[j])))


def refine_interior(theta,s,j,dth,ds):
    def f(q):
        th,ss=q
        if not (0.002 < th < np.pi/3-0.0002 and 0.0002 < ss < 0.9998):
            return 1.0
        x,y=xy_from_uv(th,ss)
        g=relgap_xy(x,y,j)
        return g*g
    r=minimize(f,[theta,s],method="Nelder-Mead",
               options={"xatol":2e-9,"fatol":1e-18,"maxiter":160})
    th,ss=r.x; x,y=xy_from_uv(th,ss)
    return dict(level=j+1,x=float(x),y=float(y),theta=float(th),s=float(ss),
                relative_gap=float(np.sqrt(max(r.fun,0))),kind="accidental")


def refine_worker(q):
    return refine_interior(*q)


def boundary_xy(boundary,t):
    if boundary=="left": return (0.5,t)
    return (np.cos(t),np.sin(t))


def boundary_spectrum(q):
    boundary,t,nlev=q
    return spectrum_xy(*boundary_xy(boundary,t),False)[:nlev]


def boundary_refine(q):
    boundary,j,a,b=q
    fun=lambda t: relgap_xy(*boundary_xy(boundary,float(t)),j)
    r=minimize_scalar(fun,bounds=(a,b),method="bounded",
                      options={"xatol":2e-10,"maxiter":100})
    x,y=boundary_xy(boundary,r.x)
    if r.fun >= 2e-5: return None
    return dict(level=j+1,x=float(x),y=float(y),relative_gap=float(r.fun),
                kind="symmetry",boundary=boundary)


def boundary_points(boundary, nscan, nlev, workers):
    # parameter t: y on x=1/2, or theta on r=1
    if boundary=="left":
        lo,hi=0.012,np.sqrt(3)/2-2e-5
    else:
        lo,hi=0.012,np.pi/3-2e-5
    ts=np.linspace(lo,hi,nscan)
    gaps=np.empty((nscan,nlev-1))
    jobs=[(boundary,t,nlev) for t in ts]
    with mp.get_context("fork").Pool(workers) as pool:
      spectra=list(pool.imap(boundary_spectrum,jobs,chunksize=2))
    for a,e in enumerate(spectra):
        gaps[a]=(e[1:]-e[:-1])/(0.5*(e[1:]+e[:-1]))
    jobs=[]
    for j in range(1,nlev-1): # omit level 1-2
        for a in range(1,nscan-1):
            if gaps[a,j] < gaps[a-1,j] and gaps[a,j] < gaps[a+1,j] and gaps[a,j] < 0.015:
                jobs.append((boundary,j,ts[a-1],ts[a+1]))
    with mp.get_context("fork").Pool(workers) as pool:
      out=list(pool.imap(boundary_refine,jobs,chunksize=1))
    return [p for p in out if p is not None]


def dedup(points, tol=2e-4):
    ans=[]
    for p in sorted(points,key=lambda z:(z["level"],z["relative_gap"])):
        if any(p["level"]==q["level"] and np.hypot(p["x"]-q["x"],p["y"]-q["y"])<tol for q in ans):
            continue
        ans.append(p)
    return ans


def main():
    global SXX,SXY,SYY,MASS,NEV
    ap=argparse.ArgumentParser()
    ap.add_argument("--mesh",type=int,default=40)
    ap.add_argument("--grid",type=int,default=65)
    ap.add_argument("--levels",type=int,default=40)
    ap.add_argument("--workers",type=int,default=48)
    ap.add_argument("--out",default="diabolical_points.json")
    a=ap.parse_args(); NEV=a.levels+2
    SXX,SXY,SYY,MASS=assemble(a.mesh)
    print(f"FEM dof={MASS.shape[0]}, grid={a.grid}^2, eigenvalues={NEV}",flush=True)
    ths=np.linspace(0.012,np.pi/3-0.0015,a.grid)
    ss=np.linspace(0.002,0.998,a.grid)
    jobs=[(t,s) for t in ths for s in ss]
    with mp.get_context("fork").Pool(a.workers) as pool:
        res=list(pool.imap(worker,jobs,chunksize=2))
    vals=np.empty((a.grid,a.grid,NEV)); vec=[]
    for k,(e,v) in enumerate(res):
        vals.reshape(-1,NEV)[k]=e; vec.append(v)
    vec=np.asarray(vec,dtype=np.float32).reshape(a.grid,a.grid,MASS.shape[0],NEV)
    print("grid eigensystems complete; evaluating Berry signs",flush=True)
    candidates=[]
    # Sign product around each cell. MASS inner products are used on its 4 edges.
    for i in range(a.grid-1):
      for k in range(a.grid-1):
        corners=[vec[i,k],vec[i+1,k],vec[i+1,k+1],vec[i,k+1]]
        ovs=[]
        for u,v in zip(corners,corners[1:]+corners[:1]):
            ovs.append(np.sum(u*(MASS@v),axis=0))
        hol=np.prod(np.sign(np.asarray(ovs)),axis=0)
        # At a simple double cone, both eigenlines in the crossing pair have
        # non-trivial Z2 holonomy. Requiring the adjacent pair suppresses false
        # signs caused by weak overlaps of rapidly changing high modes.
        pair=np.where((hol[:a.levels] < 0) & (hol[1:a.levels+1] < 0))[0]
        for j in pair:
            if j<1 or j>=a.levels: continue
            eg=[]
            for ii,kk in ((i,k),(i+1,k),(i+1,k+1),(i,k+1)):
                e=vals[ii,kk]
                eg.append((e[j+1]-e[j])/(0.5*(e[j+1]+e[j])))
            if min(eg) > 0.04: continue
            candidates.append((0.5*(ths[i]+ths[i+1]),0.5*(ss[k]+ss[k+1]),int(j)))
    print(f"Berry candidates={len(candidates)}; refining",flush=True)
    refjobs=[(t,s,j,ths[1]-ths[0],ss[1]-ss[0]) for t,s,j in candidates]
    with mp.get_context("fork").Pool(a.workers) as pool:
        pts=list(pool.imap(refine_worker,refjobs,chunksize=1))
    pts=[p for p in pts if p["relative_gap"]<2e-5 and p["s"]>0.001 and p["s"]<0.999]
    print(f"accepted interior={len(dedup(pts))}; scanning symmetry boundaries",flush=True)
    pts += boundary_points("left",401,a.levels+1,a.workers)
    pts += boundary_points("circle",401,a.levels+1,a.workers)
    # Equilateral doublets: identify directly by small adjacent gaps.
    xe,ye=0.5,np.sqrt(3)/2
    e=spectrum_xy(xe,ye,False)[:a.levels+1]
    for j,g in enumerate((e[1:]-e[:-1])/(0.5*(e[1:]+e[:-1]))):
        if j>=1 and g<2e-4:
            pts.append(dict(level=j+1,x=xe,y=ye,relative_gap=float(g),
                            kind="symmetry",boundary="equilateral"))
    pts=dedup(pts)
    meta=dict(mesh=a.mesh,dof=int(MASS.shape[0]),grid=a.grid,levels=a.levels,
              theta_min=float(ths[0]),method="P1 FEM + Z2 Berry holonomy + gap refinement",
              points=pts)
    with open(a.out,"w") as f: json.dump(meta,f,indent=2)
    print(f"wrote {a.out}: {len(pts)} points ({sum(p['kind']=='accidental' for p in pts)} accidental)",flush=True)

if __name__=="__main__": main()

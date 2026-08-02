function report = scout_value_channels(varargin)
%SCOUT_VALUE_CHANNELS Nonvalidated value-only scout for the channel geometry.
% The output is used only to choose rational polygons and rational levels.

p = inputParser;
addParameter(p,'N',80,@(x)isnumeric(x)&&isscalar(x)&&x>0);
addParameter(p,'fem_order',2,@(x)isnumeric(x)&&isscalar(x)&&x>0);
addParameter(p,'nx',121,@(x)isnumeric(x)&&isscalar(x)&&x>=11);
addParameter(p,'ny',73,@(x)isnumeric(x)&&isscalar(x)&&x>=11);
addParameter(p,'workers',24,@(x)isnumeric(x)&&isscalar(x)&&x>=0);
addParameter(p,'outdir',fullfile(pwd,'results','scout'), ...
    @(x)ischar(x)||isstring(x));
parse(p,varargin{:});
opt = p.Results;

global INTERVAL_MODE;
INTERVAL_MODE = 0;

pc = [0.78536,0.31506];
ep = [0.98258,-0.18584];
em = [0.18584,0.98258];
xv = linspace(-0.026,0.034,opt.nx);
yv = linspace(-0.016,0.020,opt.ny);

mesh = make_mesh_by_gmsh(pc(1),pc(2),1/opt.N);
[~,~,~,~,M,Axx,Axy,Ayy] = laplace_eig_lagrange_detailed( ...
    opt.fem_order,mesh.nodes,mesh.edges,mesh.elements, ...
    mesh.boundary_edges,5);
M = sparse(I_mid(M));
Axx = sparse(I_mid(Axx));
Axy = sparse(I_mid(Axy));
Ayy = sparse(I_mid(Ayy));

if opt.workers > 0
    pool = gcp('nocreate');
    if isempty(pool)
        parpool('local',opt.workers);
    end
end

[X,Y] = meshgrid(xv,yv);
raw = zeros(numel(X),3);
eigopt = struct('tol',1e-11,'maxit',1500,'isreal',true);
worker = @(x,y)value_at(x,y,pc,ep,em,M,Axx,Axy,Ayy,eigopt);
if opt.workers > 0
    parfor q = 1:numel(X)
        raw(q,:) = worker(X(q),Y(q));
    end
else
    for q = 1:numel(X)
        raw(q,:) = worker(X(q),Y(q));
    end
end

F = reshape(raw(:,1),size(X));
gap34 = reshape(raw(:,2),size(X));
gap45 = reshape(raw(:,3),size(X));
report = struct( ...
    'validated',false, ...
    'purpose','rational channel selection only', ...
    'options',opt, ...
    'pc',pc, ...
    'eplus',ep, ...
    'eminus',em, ...
    'x',xv, ...
    'y',yv, ...
    'F',F, ...
    'gap34',gap34, ...
    'gap45',gap45, ...
    'f_range',[min(F,[],'all'),max(F,[],'all')], ...
    'minimum_gap34',min(gap34,[],'all'), ...
    'minimum_gap45',min(gap45,[],'all'), ...
    'ndof',size(M,1));

outdir = char(opt.outdir);
if ~exist(outdir,'dir')
    mkdir(outdir);
end
save(fullfile(outdir,'scout.mat'),'report');
write_grid(fullfile(outdir,'scout.csv'),xv,yv,F,gap34,gap45);
write_summary(fullfile(outdir,'scout.txt'),report);
write_plot(fullfile(outdir,'scout.png'),report);
fprintf('VALUE_CHANNEL_SCOUT_DONE N=%d order=%d ndof=%d range=[%.12g,%.12g]\n', ...
    opt.N,opt.fem_order,report.ndof,report.f_range);
end

function out = value_at(x,y,pc,ep,em,M,Axx,Axy,Ayy,eigopt)
p = pc+x*ep+y*em;
alpha = (p(1)-pc(1))/pc(2);
beta = p(2)/pc(2);
g11 = 1+(alpha/beta)^2;
g12 = -alpha/(beta^2);
g22 = 1/(beta^2);
K = g11*Axx+2*g12*Axy+g22*Ayy;
[~,D] = eigs(K,M,5,'sm',eigopt);
lam = sort(real(diag(D)));
out = [lam(4)/lam(1),lam(4)-lam(3),lam(5)-lam(4)];
end

function write_grid(filename,xv,yv,F,gap34,gap45)
fid = fopen(filename,'w');
assert(fid>=0);
cleanup = onCleanup(@()fclose(fid)); %#ok<NASGU>
fprintf(fid,'xplus,xminus,f41,gap34,gap45\n');
for j = 1:numel(yv)
    for i = 1:numel(xv)
        fprintf(fid,'%.17e,%.17e,%.17e,%.17e,%.17e\n', ...
            xv(i),yv(j),F(j,i),gap34(j,i),gap45(j,i));
    end
end
end

function write_summary(filename,r)
fid = fopen(filename,'w');
assert(fid>=0);
cleanup = onCleanup(@()fclose(fid)); %#ok<NASGU>
fprintf(fid,'NONVALIDATED_SCOUT=1\n');
fprintf(fid,'N=%d\nfem_order=%d\nnx=%d\nny=%d\nndof=%d\n', ...
    r.options.N,r.options.fem_order,r.options.nx,r.options.ny,r.ndof);
fprintf(fid,'f_range=[%.17e,%.17e]\n',r.f_range);
fprintf(fid,'minimum_gap34=%.17e\nminimum_gap45=%.17e\n', ...
    r.minimum_gap34,r.minimum_gap45);
end

function write_plot(filename,r)
fig = figure('Visible','off','Color','w','Position',[100,100,1100,700]);
contourf(r.x,r.y,r.F,40,'LineStyle','none');
hold on;
contour(r.x,r.y,r.F,30,'k','LineWidth',0.4);
colorbar;
axis equal tight;
xlabel('x_+');
ylabel('x_-');
title(sprintf('Nonvalidated value scout, N=%d, order=%d', ...
    r.options.N,r.options.fem_order));
exportgraphics(fig,filename,'Resolution',180);
close(fig);
end

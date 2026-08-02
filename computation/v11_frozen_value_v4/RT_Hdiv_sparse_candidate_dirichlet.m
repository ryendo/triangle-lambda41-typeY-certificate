function data=RT_Hdiv_sparse_candidate_dirichlet(mesh,RT_order,f,mode)
%RT_HDIV_SPARSE_CANDIDATE_DIRICHLET  Candidate flux and replay matrices.
%
% This is a diagnostic copy of the assembly in
% RT_Hdiv_problem_dirichlet.  In mode "candidate" it uses an ordinary
% sparse mixed solve and returns the RT coefficients.  In mode "replay" it
% only assembles directed INTLAB matrices.  No assertion that the floating
% point mixed solve is exact is ever used.

arguments
    mesh struct
    RT_order (1,1) double {mustBeInteger,mustBeNonnegative}
    f
    mode (1,1) string {mustBeMember( ...
        mode,["candidate","replay","defect"])}
end

global INTERVAL_MODE
old_interval_mode=INTERVAL_MODE;
cleanup=onCleanup(@()restore_interval_mode(old_interval_mode)); %#ok<NASGU>
INTERVAL_MODE=mode~="candidate";

vert=I_intval(mesh.nodes);
edge=mesh.edges;
tri=mesh.elements;
nt=size(tri,1);
ne=size(edge,1);
[tri,tri2edge]=find_tri2edge_sparse(edge,tri,ne,nt);
[A,B]=RT_mixed_matrix_sparse( ...
    RT_order,vert,edge,tri,tri2edge,mode~="defect");
[F,D,f_dg]=RT_mixed_rhs_sparse( ...
    RT_order,vert,edge,tri,tri2edge,I_intval(f));

flux=[];
if mode=="candidate"
    n=size(A,1);
    m=size(B,2);
    mixed=sparse([A,B;B',sparse(m,m)]);
    rhs=zeros(n+m,size(F,2));
    rhs(n+1:end,:)=-F;
    solution=mixed\rhs;
    flux=solution(1:n,:);
end

data=struct( ...
    'flux_coefficients',flux, ...
    'flux_mass',A, ...
    'divergence_pairing',B, ...
    'rhs_moments',F, ...
    'dg_mass',D, ...
    'rhs_dg_coefficients',f_dg, ...
    'elements',tri, ...
    'rt_order',RT_order, ...
    'mode',char(mode));
end

function restore_interval_mode(value)
global INTERVAL_MODE
INTERVAL_MODE=value;
end

function [F,D,f_dg]=RT_mixed_rhs_sparse( ...
    RT_order,vert,edge,tri,tri2edge,f)
Lagrange_order=RT_order;
dof_dg_elt=RT_get_Bernstein_polynomial_nbasis_sparse(RT_order);
[basis,n_dg_elt]=Lagrange_basis_sparse(Lagrange_order);
Mn=RT_inner_product_L1L2L3_all_sparse(RT_order);
ne=size(edge,1);
nt=size(tri,1);
nv=size(vert,1);

M_ip_L2=I_zeros(n_dg_elt,n_dg_elt);
for i=1:n_dg_elt
    ei=Lagrange_create_coord_basis_sparse( ...
        basis,i,Lagrange_order);
    for j=1:n_dg_elt
        ej=Lagrange_create_coord_basis_sparse( ...
            basis,j,Lagrange_order);
        M_ip_L2(i,j)=ei'*Mn*ej;
    end
end

n_dim_f=size(f,2);
n_dg=nt*n_dg_elt;
F=I_zeros(n_dg,n_dim_f);
D=I_sparse(n_dg,n_dg);
f_dg=I_zeros(n_dg,n_dim_f);
for element=1:nt
    vert_idx=tri(element,:);
    edge_idx=tri2edge(element,:); %#ok<NASGU>
    x1=vert(vert_idx(1),1); y1=vert(vert_idx(1),2);
    x2=vert(vert_idx(2),1); y2=vert(vert_idx(2),2);
    x3=vert(vert_idx(3),1); y3=vert(vert_idx(3),2);
    Bmap=[x2-x1,x3-x1;y2-y1,y3-y1];
    local_edge_start_vert=[2,3,1];
    rows=(element-1)*dof_dg_elt+(1:dof_dg_elt);

    map=zeros(dof_dg_elt,1);
    map(1:3)=vert_idx;
    for side=1:3
        edge_index=tri2edge(element,side);
        offset=3+(Lagrange_order-1)*(side-1);
        if edge(edge_index,1)==vert_idx(local_edge_start_vert(side))
            map(offset+(1:Lagrange_order-1))= ...
                nv+(Lagrange_order-1)*(edge_index-1)+ ...
                (1:Lagrange_order-1);
        else
            map(offset+(1:Lagrange_order-1))= ...
                nv+(Lagrange_order-1)*edge_index:-1: ...
                nv+(Lagrange_order-1)*(edge_index-1)+1;
        end
    end
    interior_count=(Lagrange_order-1)*(Lagrange_order-2)/2;
    if interior_count>0
        map(3+3*(Lagrange_order-1)+(1:interior_count))= ...
            nv+(Lagrange_order-1)*ne+ ...
            interior_count*(element-1)+(1:interior_count);
    end

    local_coefficients=f(map,:);
    local_mass=M_ip_L2*det(Bmap);
    f_dg(rows,:)=local_coefficients;
    D(rows,rows)=local_mass;
    F(rows,:)=local_mass*local_coefficients;
end
end

function [tri,tri2edge]=find_tri2edge_sparse(edge,tri,ne,nt)
tri2edge=zeros(nt,3);
edge_idx=sort(edge,2)*[ne;1];
for element=1:nt
    edge_local=[2,3;1,3;1,2];
    value=sort(reshape(tri(element,edge_local),3,2),2)*[ne;1];
    [~,idx]=ismember(value,edge_idx);
    tri2edge(element,:)=idx';
end
end

function [mat_A,mat_B]= ...
    RT_mixed_matrix_sparse( ...
    RT_order,vert,edge,tri,tri2edge,build_mass)
Lagrange_order=RT_order;
[~,n_dg_elt]=Lagrange_basis_sparse(Lagrange_order);
[basis_abc,basis_ijk,nbasis]=RT_basis_sparse(RT_order);
Mn=RT_inner_product_L1L2L3_all_sparse(RT_order);
ne=size(edge,1);
nt=size(tri,1);
n_dg=nt*n_dg_elt;

M_ip_basis_ijT_all=[];
if build_mass
    Mnp1=RT_inner_product_L1L2L3_all_sparse(RT_order+1);
    M_ip_basis_ijT_all=cell(nbasis);
    for i=1:nbasis
        ei=RT_create_coord_basis_sparse( ...
            basis_abc,basis_ijk,i,RT_order);
        for j=i:nbasis
            ej=RT_create_coord_basis_sparse( ...
                basis_abc,basis_ijk,j,RT_order);
            M_ip_basis_ijT_all{j,i}=ei'*Mnp1*ej;
        end
    end
end
M_ip_div_dg=I_zeros(nbasis,n_dg_elt);
for i=1:nbasis
    ei=RT_create_coord_basis_div_sparse( ...
        basis_abc,basis_ijk,i,RT_order);
    for j=1:n_dg_elt
        ej=Lagrange_create_coord_basis_sparse( ...
            Lagrange_basis_sparse(Lagrange_order),j,Lagrange_order);
        M_ip_div_dg(i,j)=ei'*Mn*ej;
    end
end

ndof=(RT_order+1)*ne+RT_order*(RT_order+1)*nt;
mat_A=[];
if build_mass
    mat_A=I_sparse(ndof,ndof);
end
mat_B=I_sparse(ndof,n_dg);
for element=1:nt
    vert_idx=tri(element,:);
    A1=[];
    if build_mass
        x1=vert(vert_idx(1),1); y1=vert(vert_idx(1),2);
        x2=vert(vert_idx(2),1); y2=vert(vert_idx(2),2);
        x3=vert(vert_idx(3),1); y3=vert(vert_idx(3),2);
        Bmap=[x2-x1,x3-x1;y2-y1,y3-y1];
        assert(I_inf(det(Bmap))>0, ...
            'An RT element Jacobian is not positive.');
        A1=I_zeros(nbasis,nbasis);
        for i=1:nbasis
            for j=1:i
                physical_moment= ...
                    Bmap*M_ip_basis_ijT_all{i,j}*Bmap'/det(Bmap);
                A1(i,j)=trace(physical_moment);
            end
        end
        A1=A1+tril(A1,-1)';
    end

    edge_idx=tri2edge(element,:);
    local_edge_start_vert=[2,3,1];
    map=zeros(nbasis,1);
    rows_dg=(element-1)*n_dg_elt+(1:n_dg_elt);
    orientation=ones(nbasis,1);
    for side=1:3
        indices=(RT_order+1)*(side-1)+(1:RT_order+1);
        if edge(edge_idx(side),1)== ...
                vert_idx(local_edge_start_vert(side))
            map(indices)=(RT_order+1)*(edge_idx(side)-1)+ ...
                (1:RT_order+1);
        else
            map(indices)=(RT_order+1)*edge_idx(side):-1: ...
                (RT_order+1)*(edge_idx(side)-1)+1;
            orientation(indices)=-1;
        end
    end
    interior_count=RT_order*(RT_order+1);
    if interior_count>0
        map(3*(RT_order+1)+(1:interior_count))= ...
            (RT_order+1)*ne+interior_count*(element-1)+ ...
            (1:interior_count);
    end
    sign_matrix=diag(orientation);
    if build_mass
        mat_A(map,map)=mat_A(map,map)+ ...
            sign_matrix*A1*sign_matrix;
    end
    mat_B(map,rows_dg)=sign_matrix*M_ip_div_dg;
end
end

function M=RT_inner_product_L1L2L3_all_sparse(order)
ijk=create_ijk_sparse(order);
len=size(ijk,1);
M=I_zeros(len,len);
for p=1:len
    for q=p:len
        M(p,q)=RT_integral_L1L2L3_ijk_sparse( ...
            ijk(p,1)+ijk(q,1), ...
            ijk(p,2)+ijk(q,2), ...
            ijk(p,3)+ijk(q,3));
    end
end
M=M+triu(M,1)';
end

function e=RT_create_coord_basis_sparse( ...
    basis_abc,basis_ijk,idx,RT_order)
len=RT_get_Bernstein_polynomial_nbasis_sparse(RT_order+1);
e=I_zeros(len,2);
a=basis_abc(idx,1);
b=basis_abc(idx,2);
c=basis_abc(idx,3);
i=basis_ijk(idx,1);
j=basis_ijk(idx,2);
k=basis_ijk(idx,3);
e(RT_map_ijk_to_idx_sparse(i+1,j,k,RT_order+1),1)=a;
e(RT_map_ijk_to_idx_sparse(i,j+1,k,RT_order+1),1)=a+c;
e(RT_map_ijk_to_idx_sparse(i,j,k+1,RT_order+1),1)=a;
e(RT_map_ijk_to_idx_sparse(i+1,j,k,RT_order+1),2)=b;
e(RT_map_ijk_to_idx_sparse(i,j+1,k,RT_order+1),2)=b;
e(RT_map_ijk_to_idx_sparse(i,j,k+1,RT_order+1),2)=b+c;
end

function e=RT_create_coord_basis_div_sparse( ...
    basis_abc,basis_ijk,idx,RT_order)
len=RT_get_Bernstein_polynomial_nbasis_sparse(RT_order);
e=I_zeros(len,1);
f=I_zeros(len,1);
a=basis_abc(idx,1);
b=basis_abc(idx,2);
c=basis_abc(idx,3);
i=basis_ijk(idx,1);
j=basis_ijk(idx,2);
k=basis_ijk(idx,3);
e(RT_map_ijk_to_idx_sparse(i,j,k,RT_order))= ...
    a*(j-i)+c*(j+1);
e(RT_map_ijk_to_idx_sparse(i-1,j+1,k,RT_order))=-(a+c)*i;
e(RT_map_ijk_to_idx_sparse(i-1,j,k+1,RT_order))=-a*i;
e(RT_map_ijk_to_idx_sparse(i+1,j-1,k,RT_order))=a*j;
e(RT_map_ijk_to_idx_sparse(i,j-1,k+1,RT_order))=a*j;
f(RT_map_ijk_to_idx_sparse(i,j,k,RT_order))= ...
    b*(k-i)+c*(k+1);
f(RT_map_ijk_to_idx_sparse(i-1,j,k+1,RT_order))=-(b+c)*i;
f(RT_map_ijk_to_idx_sparse(i-1,j+1,k,RT_order))=-b*i;
f(RT_map_ijk_to_idx_sparse(i+1,j,k-1,RT_order))=b*k;
f(RT_map_ijk_to_idx_sparse(i,j+1,k-1,RT_order))=b*k;
e=e+f;
end

function idx=RT_map_ijk_to_idx_sparse(i,j,k,n)
idx=(n-i)*(n-i+1)/2+(n-i-j)+1;
if i+j+k~=n
    idx=-1;
end
if i<0||j<0||k<0
    idx=[];
end
end

function ijk=create_ijk_sparse(n)
ijk=zeros((n+1)*(n+2)/2,3);
index=1;
for p=n:-1:0
    for q=n-p:-1:0
        ijk(index,:)=[p,q,n-p-q];
        index=index+1;
    end
end
end

function [basis_abc,basis_ijk,nbasis]=RT_basis_sparse(n)
nbasis=RT_get_nbasis_sparse(n);
basis_abc=zeros(nbasis,3);
basis_ijk=zeros(nbasis,3);
index=1;

basis_abc(index,:)=[0,0,1]; basis_ijk(index,:)=[0,n,0];
index=index+1;
for p=n-1:-1:1
    basis_abc(index,:)=[1,0,0];
    basis_ijk(index,:)=[0,p,n-p];
    index=index+1;
end
if n~=0
    basis_abc(index,:)=[0,1,0];
    basis_ijk(index,:)=[0,0,n];
    index=index+1;
end

basis_abc(index,:)=[-1,0,1]; basis_ijk(index,:)=[0,0,n];
index=index+1;
for p=n-1:-1:1
    basis_abc(index,:)=[-1,0,0];
    basis_ijk(index,:)=[n-p,0,p];
    index=index+1;
end
if n~=0
    basis_abc(index,:)=[-1,0,0];
    basis_ijk(index,:)=[n,0,0];
    index=index+1;
end

basis_abc(index,:)=[0,-1,1]; basis_ijk(index,:)=[n,0,0];
index=index+1;
for p=n-1:-1:1
    basis_abc(index,:)=[0,-1,0];
    basis_ijk(index,:)=[p,n-p,0];
    index=index+1;
end
if n~=0
    basis_abc(index,:)=[0,-1,1];
    basis_ijk(index,:)=[0,n,0];
    index=index+1;
end

if n>=1
    basis_abc(index,:)=[0,0,1]; basis_ijk(index,:)=[n,0,0];
    index=index+1;
    basis_abc(index,:)=[-1,0,1]; basis_ijk(index,:)=[0,n,0];
    index=index+1;
end
if n>=2
    for p=n-1:-1:1
        basis_abc(index,:)=[1,-1,0];
        basis_ijk(index,:)=[0,p,n-p];
        index=index+1;
    end
    for p=n-1:-1:1
        basis_abc(index,:)=[0,1,0];
        basis_ijk(index,:)=[n-p,0,p];
        index=index+1;
    end
    for p=n-1:-1:1
        basis_abc(index,:)=[-1,0,0];
        basis_ijk(index,:)=[p,n-p,0];
        index=index+1;
    end
    for p=n-1:-1:1
        basis_abc(index,:)=[0,0,1];
        basis_ijk(index,:)=[p,n-p,0];
        index=index+1;
    end
end
if n>=3
    for p=n-2:-1:1
        for q=n-1-p:-1:1
            basis_abc(index,:)=[1,0,0];
            basis_ijk(index,:)=[p,q,n-p-q];
            index=index+1;
        end
    end
    for p=n-2:-1:1
        for q=n-1-p:-1:1
            basis_abc(index,:)=[0,1,0];
            basis_ijk(index,:)=[p,q,n-p-q];
            index=index+1;
        end
    end
end
assert(index==nbasis+1,'RT basis enumeration is inconsistent.');
end

function nbasis=RT_get_Bernstein_polynomial_nbasis_sparse(degree)
nbasis=(degree+1)*(degree+2)/2;
end

function nbasis=RT_get_nbasis_sparse(order)
nbasis=(order+1)*(order+3);
end

function y=RT_integral_L1L2L3_ijk_sparse(i,j,k)
y=factorial(i)*factorial(j)*factorial(k)/ ...
    I_intval(factorial(i+j+k+2));
end

function e=Lagrange_create_coord_basis_sparse(basis,idx,order)
len=Lagrange_get_nbasis_sparse(order);
e=zeros(len,1);
i=basis(idx,1);
j=basis(idx,2);
k=basis(idx,3);
e(map_ijk_to_idx_sparse(i,j,k,order),1)=1;
end

function [basis,nbasis]=Lagrange_basis_sparse(n)
nbasis=Lagrange_get_nbasis_sparse(n);
basis=zeros(nbasis,3);
index=1;
basis(index,:)=[n,0,0]; index=index+1;
if n>0
    basis(index,:)=[0,n,0]; index=index+1;
    basis(index,:)=[0,0,n]; index=index+1;
end
for p=n-1:-1:1
    basis(index,:)=[0,p,n-p]; index=index+1;
end
for p=n-1:-1:1
    basis(index,:)=[n-p,0,p]; index=index+1;
end
for p=n-1:-1:1
    basis(index,:)=[p,n-p,0]; index=index+1;
end
for p=n-2:-1:1
    for q=n-1-p:-1:1
        basis(index,:)=[p,q,n-p-q]; index=index+1;
    end
end
end

function nbasis=Lagrange_get_nbasis_sparse(order)
nbasis=(order+1)*(order+2)/2;
end

function idx=map_ijk_to_idx_sparse(i,j,k,n)
idx=(n-i)*(n-i+1)/2+(n-i-j)+1;
if i+j+k~=n
    idx=-1;
end
if i<0||j<0||k<0
    idx=[];
end
end

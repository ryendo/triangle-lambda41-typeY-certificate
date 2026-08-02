function value=RT_Hdiv_sparse_mismatch_squared_dirichlet( ...
    mesh,RT_order,u_full,q,rho,determinant_enclosures, ...
    jacobian_enclosures)
%RT_HDIV_SPARSE_MISMATCH_SQUARED_DIRICHLET
% Direct interval enclosure of ||grad(u_h)-rho*q_h||_L2^2.
%
% The scalar gradient and the Raviart--Thomas field are first represented
% in the same barycentric monomial basis on each element.  Their
% coefficients are subtracted before the square is integrated.  This
% avoids the cancellation loss in
%   ||grad u||^2-2*rho*(grad u,q)+rho^2*||q||^2
% on a parameter interval.

arguments
    mesh struct
    RT_order (1,1) double {mustBeInteger,mustBeNonnegative}
    u_full
    q
    rho
    determinant_enclosures = []
    jacobian_enclosures = []
end
assert(RT_order>=1,'The direct mismatch routine requires order at least 1.');

vert=I_intval(mesh.nodes);
edge=mesh.edges;
tri=mesh.elements;
nt=size(tri,1);
ne=size(edge,1);
nv=size(vert,1);
[tri,tri2edge]=find_tri2edge_mismatch(edge,tri,ne,nt);
assert(all(tri2edge(:)>=1&tri2edge(:)<=ne)&& ...
    all(arrayfun(@(k)numel(unique(tri2edge(k,:)))==3,1:nt)), ...
    'The element-to-edge map is invalid.');
expected_scalar_dofs=nv+(RT_order-1)*ne+ ...
    (RT_order-1)*(RT_order-2)/2*nt;
expected_rt_dofs=(RT_order+1)*ne+RT_order*(RT_order+1)*nt;
assert(size(u_full,1)==expected_scalar_dofs&&size(u_full,2)==1&& ...
    size(q,1)==expected_rt_dofs&&size(q,2)==1, ...
    'A coefficient vector has an unexpected length.');
assert(all(isfinite(I_inf(u_full)))&&all(isfinite(I_sup(u_full)))&& ...
    all(isfinite(I_inf(q)))&&all(isfinite(I_sup(q)))&& ...
    isfinite(I_inf(rho))&&isfinite(I_sup(rho))&&I_inf(rho)>0, ...
    'The coefficients and rho must be finite, with rho positive.');
use_supplied_determinants=~isempty(determinant_enclosures);
if use_supplied_determinants
    assert(size(determinant_enclosures,1)==nt&& ...
        size(determinant_enclosures,2)==1&& ...
        all(isfinite(I_inf(determinant_enclosures)))&& ...
        all(isfinite(I_sup(determinant_enclosures)))&& ...
        all(I_inf(determinant_enclosures)>0), ...
        'The supplied element determinants are invalid.');
end
use_supplied_jacobians=~isempty(jacobian_enclosures);
assert(use_supplied_jacobians==use_supplied_determinants, ...
    'Supplied determinants and Jacobians must be used together.');
if use_supplied_jacobians
    assert(size(jacobian_enclosures,1)==4&& ...
        size(jacobian_enclosures,2)==nt&& ...
        all(isfinite(I_inf(jacobian_enclosures)),'all')&& ...
        all(isfinite(I_sup(jacobian_enclosures)),'all'), ...
        'The supplied element Jacobians are invalid.');
end

scalar_order=RT_order;
[scalar_basis,nscalar]=Lagrange_basis_mismatch(scalar_order);
[basis_abc,basis_ijk,nrt]=RT_basis_mismatch(RT_order);
M=monomial_mass_mismatch(RT_order+1);
nmon=size(M,1);
gradient_basis_x=I_zeros(nmon,nscalar);
gradient_basis_y=I_zeros(nmon,nscalar);
for local_index=1:nscalar
    unit=I_zeros(nscalar,1);
    unit(local_index)=1;
    basis_gradient=scalar_gradient_mismatch( ...
        unit,scalar_basis,scalar_order);
    basis_gradient=elevate_two_degrees_mismatch( ...
        basis_gradient,scalar_order-1);
    gradient_basis_x(:,local_index)=basis_gradient(:,1);
    gradient_basis_y(:,local_index)=basis_gradient(:,2);
end
flux_basis_x=I_zeros(nmon,nrt);
flux_basis_y=I_zeros(nmon,nrt);
for local_index=1:nrt
    basis_flux=RT_create_coord_basis_mismatch( ...
        basis_abc,basis_ijk,local_index,RT_order);
    flux_basis_x(:,local_index)=basis_flux(:,1);
    flux_basis_y(:,local_index)=basis_flux(:,2);
end
local_edge_start_vert=[2,3,1];
scalar_interior_count=(scalar_order-1)*(scalar_order-2)/2;
rt_interior_count=RT_order*(RT_order+1);

value=I_intval(0);
for element=1:nt
    vert_idx=tri(element,:);
    x1=vert(vert_idx(1),1); y1=vert(vert_idx(1),2);
    x2=vert(vert_idx(2),1); y2=vert(vert_idx(2),2);
    x3=vert(vert_idx(3),1); y3=vert(vert_idx(3),2);
    generic_B=[x2-x1,x3-x1;y2-y1,y3-y1];
    if use_supplied_jacobians
        entries=jacobian_enclosures(:,element);
        B=[entries(1),entries(3);entries(2),entries(4)];
        detB=I_intval(determinant_enclosures(element,1));
        generic_detB=det(generic_B);
        assert(I_inf(generic_detB)<=I_sup(detB)&& ...
            I_inf(detB)<=I_sup(generic_detB), ...
            'A supplied determinant is inconsistent with the node box.');
        for row=1:2
            for column=1:2
                assert(I_inf(generic_B(row,column))<= ...
                        I_sup(B(row,column))&& ...
                    I_inf(B(row,column))<= ...
                        I_sup(generic_B(row,column)), ...
                    'A supplied Jacobian misses the node box.');
            end
        end
    else
        B=generic_B;
        detB=det(generic_B);
    end
    assert(I_inf(detB)>0,'An element Jacobian is not positive.');

    scalar_map=zeros(nscalar,1);
    scalar_map(1:3)=vert_idx;
    for side=1:3
        edge_index=tri2edge(element,side);
        offset=3+(scalar_order-1)*(side-1);
        if edge(edge_index,1)==vert_idx(local_edge_start_vert(side))
            scalar_map(offset+(1:scalar_order-1))= ...
                nv+(scalar_order-1)*(edge_index-1)+ ...
                (1:scalar_order-1);
        else
            scalar_map(offset+(1:scalar_order-1))= ...
                nv+(scalar_order-1)*edge_index:-1: ...
                nv+(scalar_order-1)*(edge_index-1)+1;
        end
    end
    if scalar_interior_count>0
        scalar_map(3+3*(scalar_order-1)+ ...
            (1:scalar_interior_count))= ...
            nv+(scalar_order-1)*ne+ ...
            scalar_interior_count*(element-1)+ ...
            (1:scalar_interior_count);
    end
    scalar_coefficients=I_intval(u_full(scalar_map));
    gradient_reference=[ ...
        gradient_basis_x*scalar_coefficients, ...
        gradient_basis_y*scalar_coefficients];
    assert(size(gradient_reference,1)== ...
        monomial_count_mismatch(RT_order+1), ...
        'The elevated gradient has the wrong degree.');

    rt_map=zeros(nrt,1);
    orientation=ones(nrt,1);
    edge_idx=tri2edge(element,:);
    for side=1:3
        indices=(RT_order+1)*(side-1)+(1:RT_order+1);
        if edge(edge_idx(side),1)== ...
                vert_idx(local_edge_start_vert(side))
            rt_map(indices)=(RT_order+1)*(edge_idx(side)-1)+ ...
                (1:RT_order+1);
        else
            rt_map(indices)=(RT_order+1)*edge_idx(side):-1: ...
                (RT_order+1)*(edge_idx(side)-1)+1;
            orientation(indices)=-1;
        end
    end
    if rt_interior_count>0
        rt_map(3*(RT_order+1)+(1:rt_interior_count))= ...
            (RT_order+1)*ne+rt_interior_count*(element-1)+ ...
            (1:rt_interior_count);
    end
    local_q=I_intval(orientation).*I_intval(q(rt_map));
    flux_reference=[flux_basis_x*local_q,flux_basis_y*local_q];
    assert(size(flux_reference,1)==size(gradient_reference,1), ...
        'The scalar gradient and RT flux degrees do not agree.');

    gradient_numerator=[ ...
        (B(2,2)*gradient_reference(:,1)- ...
            B(2,1)*gradient_reference(:,2)), ...
        (-B(1,2)*gradient_reference(:,1)+ ...
            B(1,1)*gradient_reference(:,2))];
    flux_numerator=(B*flux_reference')';
    residual=(gradient_numerator- ...
        I_intval(rho)*flux_numerator)/detB;
    local_value=detB*( ...
        residual(:,1)'*M*residual(:,1)+ ...
        residual(:,2)'*M*residual(:,2));
    value=value+local_value;
end
assert(isfinite(I_inf(value))&&isfinite(I_sup(value))&& ...
    I_sup(value)>=0,'The direct mismatch norm is not finite.');
end

function gradient=scalar_gradient_mismatch(coefficients,basis,order)
len=monomial_count_mismatch(order-1);
gradient=I_zeros(len,2);
for index=1:size(basis,1)
    coefficient=coefficients(index);
    i=basis(index,1);
    j=basis(index,2);
    k=basis(index,3);
    if i>0
        row=map_ijk_mismatch(i-1,j,k,order-1);
        gradient(row,1)=gradient(row,1)-i*coefficient;
        gradient(row,2)=gradient(row,2)-i*coefficient;
    end
    if j>0
        row=map_ijk_mismatch(i,j-1,k,order-1);
        gradient(row,1)=gradient(row,1)+j*coefficient;
    end
    if k>0
        row=map_ijk_mismatch(i,j,k-1,order-1);
        gradient(row,2)=gradient(row,2)+k*coefficient;
    end
end
end

function elevated=elevate_two_degrees_mismatch(coefficients,order)
target_order=order+2;
elevated=I_zeros(monomial_count_mismatch(target_order), ...
    size(coefficients,2));
ijk=create_ijk_mismatch(order);
offsets=create_ijk_mismatch(2);
for source=1:size(ijk,1)
    for offset=1:size(offsets,1)
        alpha=offsets(offset,:);
        multiplier=factorial(2)/prod(factorial(alpha));
        exponent=ijk(source,:)+alpha;
        row=map_ijk_mismatch( ...
            exponent(1),exponent(2),exponent(3),target_order);
        elevated(row,:)=elevated(row,:)+ ...
            multiplier*coefficients(source,:);
    end
end
end

function M=monomial_mass_mismatch(order)
ijk=create_ijk_mismatch(order);
len=size(ijk,1);
M=I_zeros(len,len);
for p=1:len
    for q=p:len
        exponent=ijk(p,:)+ijk(q,:);
        M(p,q)=factorial(exponent(1))*factorial(exponent(2))* ...
            factorial(exponent(3))/ ...
            I_intval(factorial(sum(exponent)+2));
    end
end
M=M+triu(M,1)';
end

function e=RT_create_coord_basis_mismatch( ...
    basis_abc,basis_ijk,idx,order)
e=I_zeros(monomial_count_mismatch(order+1),2);
a=basis_abc(idx,1);
b=basis_abc(idx,2);
c=basis_abc(idx,3);
i=basis_ijk(idx,1);
j=basis_ijk(idx,2);
k=basis_ijk(idx,3);
e(map_ijk_mismatch(i+1,j,k,order+1),1)=a;
e(map_ijk_mismatch(i,j+1,k,order+1),1)=a+c;
e(map_ijk_mismatch(i,j,k+1,order+1),1)=a;
e(map_ijk_mismatch(i+1,j,k,order+1),2)=b;
e(map_ijk_mismatch(i,j+1,k,order+1),2)=b;
e(map_ijk_mismatch(i,j,k+1,order+1),2)=b+c;
end

function [basis_abc,basis_ijk,nbasis]=RT_basis_mismatch(n)
nbasis=(n+1)*(n+3);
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
    basis_abc(index,:)=[0,1,0]; basis_ijk(index,:)=[0,0,n];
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
    basis_abc(index,:)=[-1,0,0]; basis_ijk(index,:)=[n,0,0];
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
    basis_abc(index,:)=[0,-1,1]; basis_ijk(index,:)=[0,n,0];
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

function [basis,nbasis]=Lagrange_basis_mismatch(n)
nbasis=monomial_count_mismatch(n);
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
assert(index==nbasis+1, ...
    'The scalar basis enumeration is inconsistent.');
end

function [tri,tri2edge]=find_tri2edge_mismatch(edge,tri,ne,nt)
tri2edge=zeros(nt,3);
edge_idx=sort(edge,2)*[ne;1];
for element=1:nt
    edge_local=[2,3;1,3;1,2];
    value=sort(reshape(tri(element,edge_local),3,2),2)*[ne;1];
    [~,idx]=ismember(value,edge_idx);
    tri2edge(element,:)=idx';
end
end

function ijk=create_ijk_mismatch(n)
ijk=zeros(monomial_count_mismatch(n),3);
index=1;
for p=n:-1:0
    for q=n-p:-1:0
        ijk(index,:)=[p,q,n-p-q];
        index=index+1;
    end
end
end

function idx=map_ijk_mismatch(i,j,k,n)
assert(i>=0&&j>=0&&k>=0&&i+j+k==n, ...
    'Invalid barycentric exponent.');
idx=(n-i)*(n-i+1)/2+(n-i-j)+1;
end

function count=monomial_count_mismatch(n)
count=(n+1)*(n+2)/2;
end

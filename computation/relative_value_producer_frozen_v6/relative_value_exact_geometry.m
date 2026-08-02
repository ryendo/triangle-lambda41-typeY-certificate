function exact=relative_value_exact_geometry( ...
    object,node,number_of_pieces)
%RELATIVE_VALUE_EXACT_GEOMETRY Exact rational certificate geometry.
%
% The parameter q runs from -1 to 1.  Boundary objects are oriented
% counterclockwise.  The returned direction is dp/dq and is used only as a
% nonzero direction by the frozen v11 polynomial enclosure.

object=char(object);
allowed={'bottom','right','top','left','separator','path'};
assert(any(strcmp(object,allowed))&& ...
    isnumeric(node)&&isscalar(node)&&isfinite(node)&& ...
    node==round(node)&&node>=0&& ...
    isnumeric(number_of_pieces)&&isscalar(number_of_pieces)&& ...
    isfinite(number_of_pieces)&& ...
    number_of_pieces==round(number_of_pieces)&& ...
    number_of_pieces>=1&&node<=number_of_pieces, ...
    'Invalid relative-boundary geometry index.');
nsub=int64(number_of_pieces);
node_integer=int64(node);

pc={rat(78536,100000),rat(31506,100000)};
ep={rat(98258,100000),rat(-18584,100000)};
em={rat(18584,100000),rat(98258,100000)};
rx=rat(12,100);
ry=rat(9,100);
seed=rat(85,1000);

det_frame=rat_add( ...
    rat_mul(ep{1},em{2}),rat_neg(rat_mul(ep{2},em{1})));
dot_frame=rat_add( ...
    rat_mul(ep{1},em{1}),rat_mul(ep{2},em{2}));
assert(det_frame.numerator>0&&dot_frame.numerator==0, ...
    'The exact affine frame is not positively orthogonal.');

q=rat_add(rat(-1,1), ...
    rat_mul(rat(2,1),rat(node_integer,nsub)));
zero=rat(0,1);
switch object
    case 'bottom'
        xi=rat_mul(rx,q);
        eta=rat_neg(ry);
        direction={rat_mul(rx,ep{1}),rat_mul(rx,ep{2})};
    case 'right'
        xi=rx;
        eta=rat_mul(ry,q);
        direction={rat_mul(ry,em{1}),rat_mul(ry,em{2})};
    case 'top'
        xi=rat_neg(rat_mul(rx,q));
        eta=ry;
        direction={ ...
            rat_neg(rat_mul(rx,ep{1})), ...
            rat_neg(rat_mul(rx,ep{2}))};
    case 'left'
        xi=rat_neg(rx);
        eta=rat_neg(rat_mul(ry,q));
        direction={ ...
            rat_neg(rat_mul(ry,em{1})), ...
            rat_neg(rat_mul(ry,em{2}))};
    case 'separator'
        xi=rat_mul(rx,q);
        eta=zero;
        direction={rat_mul(rx,ep{1}),rat_mul(rx,ep{2})};
    case 'path'
        xi=zero;
        eta=rat_mul(seed,q);
        direction={rat_mul(seed,em{1}),rat_mul(seed,em{2})};
end

point=cell(1,2);
for coordinate=1:2
    point{coordinate}=rat_add( ...
        rat_add(pc{coordinate}, ...
            rat_mul(xi,ep{coordinate})), ...
        rat_mul(eta,em{coordinate}));
end
point_interval=[rat_interval(point{1}),rat_interval(point{2})];
direction_interval=[ ...
    rat_interval(direction{1}),rat_interval(direction{2})];
assert(I_inf(point_interval(1))>0.5&& ...
    I_inf(point_interval(2))>0&& ...
    I_sup(point_interval(1)^2+point_interval(2)^2)<1&& ...
    I_inf(sum(direction_interval.^2))>0, ...
    'An exact relative-boundary endpoint is outside the chamber.');

exact=struct( ...
    'schema','relative-boundary-exact-geometry-v1', ...
    'object',object, ...
    'node',double(node_integer), ...
    'number_of_pieces',double(nsub), ...
    'q_rational',rat_text(q), ...
    'xi_rational',rat_text(xi), ...
    'eta_rational',rat_text(eta), ...
    'point_rational',{{rat_text(point{1}),rat_text(point{2})}}, ...
    'direction_rational',{{ ...
        rat_text(direction{1}),rat_text(direction{2})}}, ...
    'point_interval',point_interval, ...
    'direction_interval',direction_interval, ...
    'frame_determinant_rational',rat_text(det_frame));
end

function value=rat(numerator,denominator)
numerator=int64(numerator);
denominator=int64(denominator);
assert(denominator~=0);
if denominator<0
    numerator=-numerator;
    denominator=-denominator;
end
common=gcd(abs(numerator),denominator);
value=struct( ...
    'numerator',idivide(numerator,common), ...
    'denominator',idivide(denominator,common));
end

function value=rat_add(first,second)
g=gcd(first.denominator,second.denominator);
first_scale=idivide(second.denominator,g);
second_scale=idivide(first.denominator,g);
value=rat(checked_add( ...
        checked_multiply(first.numerator,first_scale), ...
        checked_multiply(second.numerator,second_scale)), ...
    checked_multiply(first.denominator,first_scale));
end

function value=rat_mul(first,second)
g1=gcd(abs(first.numerator),second.denominator);
g2=gcd(abs(second.numerator),first.denominator);
first_n=idivide(first.numerator,g1);
second_d=idivide(second.denominator,g1);
second_n=idivide(second.numerator,g2);
first_d=idivide(first.denominator,g2);
value=rat( ...
    checked_multiply(first_n,second_n), ...
    checked_multiply(first_d,second_d));
end

function value=rat_neg(input)
assert(input.numerator~=intmin('int64'), ...
    'An exact rational negation overflowed int64.');
value=rat(-input.numerator,input.denominator);
end

function result=checked_multiply(first,second)
result=first.*second;
assert(second==0||idivide(result,second)==first, ...
    'An exact rational product overflowed int64.');
end

function result=checked_add(first,second)
result=first+second;
if second>=0
    assert(result>=first,'An exact rational sum overflowed int64.');
else
    assert(result<=first,'An exact rational sum overflowed int64.');
end
end

function text=rat_text(value)
text=sprintf('%d/%d',value.numerator,value.denominator);
end

function value=rat_interval(rational)
value=I_intval(sprintf('%d',rational.numerator))/ ...
    I_intval(sprintf('%d',rational.denominator));
end

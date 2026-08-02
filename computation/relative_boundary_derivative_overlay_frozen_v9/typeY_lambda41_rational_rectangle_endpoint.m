function exact=typeY_lambda41_rational_rectangle_endpoint( ...
    side,node,number_of_pieces)
%TYPEY_LAMBDA41_RATIONAL_RECTANGLE_ENDPOINT
% Exact endpoint geometry for the relative-boundary certificate.
%
% The four boundary objects are parametrized counterclockwise.  The
% separator and path are parametrized from left to right and from bottom
% to top, respectively.  The function name intentionally matches the
% frozen v11 geometry interface; this source has its own checked digest.

side=char(side);
allowed={'bottom','right','top','left','separator','path'};
assert(any(strcmp(side,allowed))&& ...
    isnumeric(node)&&isscalar(node)&&isfinite(node)&& ...
    node==round(node)&&node>=0&& ...
    isnumeric(number_of_pieces)&&isscalar(number_of_pieces)&& ...
    isfinite(number_of_pieces)&& ...
    number_of_pieces==round(number_of_pieces)&& ...
    number_of_pieces>=1&&node<=number_of_pieces, ...
    'Invalid relative-boundary endpoint.');
nsub=int64(number_of_pieces);
node_integer=int64(node);

C={rat_endpoint(78536,100000),rat_endpoint(31506,100000)};
EP={rat_endpoint(98258,100000),rat_endpoint(-18584,100000)};
EM={rat_endpoint(18584,100000),rat_endpoint(98258,100000)};
rx=rat_endpoint(12,100);
ry=rat_endpoint(9,100);
seed_radius=rat_endpoint(85,1000);
zero=rat_endpoint(0,1);

fraction=rat_endpoint(node_integer,nsub);
q=rat_add_endpoint( ...
    rat_endpoint(-1,1), ...
    rat_mul_endpoint(rat_endpoint(2,1),fraction));

switch side
    case 'bottom'
        xi=rat_mul_endpoint(rx,q);
        eta=rat_neg_endpoint(ry);
        direction=EP;
    case 'right'
        xi=rx;
        eta=rat_mul_endpoint(ry,q);
        direction=EM;
    case 'top'
        xi=rat_neg_endpoint(rat_mul_endpoint(rx,q));
        eta=ry;
        direction={rat_neg_endpoint(EP{1}),rat_neg_endpoint(EP{2})};
    case 'left'
        xi=rat_neg_endpoint(rx);
        eta=rat_neg_endpoint(rat_mul_endpoint(ry,q));
        direction={rat_neg_endpoint(EM{1}),rat_neg_endpoint(EM{2})};
    case 'separator'
        xi=rat_mul_endpoint(rx,q);
        eta=zero;
        direction=EP;
    case 'path'
        xi=zero;
        eta=rat_mul_endpoint(seed_radius,q);
        direction=EM;
end

point=cell(1,2);
for coordinate=1:2
    point{coordinate}=rat_add_endpoint( ...
        rat_add_endpoint(C{coordinate}, ...
            rat_mul_endpoint(xi,EP{coordinate})), ...
        rat_mul_endpoint(eta,EM{coordinate}));
end
point_interval=[ ...
    rat_interval_endpoint(point{1}), ...
    rat_interval_endpoint(point{2})];
direction_interval=[ ...
    rat_interval_endpoint(direction{1}), ...
    rat_interval_endpoint(direction{2})];
assert(I_inf(point_interval(1))>0.5&& ...
    I_inf(point_interval(2))>0&& ...
    I_sup(point_interval(1)^2+point_interval(2)^2)<1, ...
    'An exact endpoint is outside the triangle chamber.');

exact=struct( ...
    'schema','relative-boundary-rational-endpoint-v1', ...
    'side',side, ...
    'node',double(node_integer), ...
    'number_of_pieces',double(nsub), ...
    'point_rational',{{ ...
        rat_text_endpoint(point{1}), ...
        rat_text_endpoint(point{2})}}, ...
    'direction_rational',{{ ...
        rat_text_endpoint(direction{1}), ...
        rat_text_endpoint(direction{2})}}, ...
    'point_interval',point_interval, ...
    'direction_interval',direction_interval);
end

function value=rat_endpoint(numerator,denominator)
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

function value=rat_add_endpoint(first,second)
value=rat_endpoint( ...
    checked_add_endpoint( ...
        checked_multiply_endpoint( ...
            first.numerator,second.denominator), ...
        checked_multiply_endpoint( ...
            second.numerator,first.denominator)), ...
    checked_multiply_endpoint( ...
        first.denominator,second.denominator));
end

function value=rat_mul_endpoint(first,second)
g1=gcd(abs(first.numerator),second.denominator);
g2=gcd(abs(second.numerator),first.denominator);
first_n=idivide(first.numerator,g1);
second_d=idivide(second.denominator,g1);
second_n=idivide(second.numerator,g2);
first_d=idivide(first.denominator,g2);
value=rat_endpoint( ...
    checked_multiply_endpoint(first_n,second_n), ...
    checked_multiply_endpoint(first_d,second_d));
end

function value=rat_neg_endpoint(input)
value=rat_endpoint(-input.numerator,input.denominator);
end

function result=checked_multiply_endpoint(first,second)
result=first.*second;
assert(second==0||idivide(result,second)==first, ...
    'An exact rational product overflowed int64.');
end

function result=checked_add_endpoint(first,second)
result=first+second;
if second>=0
    assert(result>=first,'An exact rational sum overflowed int64.');
else
    assert(result<=first,'An exact rational sum overflowed int64.');
end
end

function text=rat_text_endpoint(value)
text=sprintf('%d/%d',value.numerator,value.denominator);
end

function value=rat_interval_endpoint(rational)
value=I_intval(sprintf('%d',rational.numerator))/ ...
    I_intval(sprintf('%d',rational.denominator));
end
